"""Bounded same-origin crawler for authorized AI Look scans.

The crawler never expands scope: every URL is checked against the shared
ScopeEngine before it is queued and again by BaseVulnerabilityAdapter before
network access. Requests reserve from the shared scan BudgetManager.
"""
from __future__ import annotations

import time
from collections import deque
from dataclasses import dataclass, field
from html.parser import HTMLParser
from typing import Dict, List, Optional, Set, Tuple
from urllib.parse import parse_qsl, urldefrag, urljoin, urlparse

from .budget import target_origin
from .framework import BaseVulnerabilityAdapter, TestRequest
from .models import TestOutcome


@dataclass(frozen=True)
class CrawlLimits:
    max_pages: int = 25
    max_depth: int = 2
    max_seconds: float = 60.0

    def __post_init__(self) -> None:
        if isinstance(self.max_pages, bool) or self.max_pages <= 0:
            raise ValueError("max_pages must be positive")
        if isinstance(self.max_depth, bool) or self.max_depth < 0:
            raise ValueError("max_depth must be non-negative")
        if self.max_seconds <= 0:
            raise ValueError("max_seconds must be positive")


@dataclass
class DiscoveredInput:
    url: str
    method: str
    parameters: Dict[str, str]
    source: str


@dataclass
class CrawlResult:
    start_url: str
    pages: List[str] = field(default_factory=list)
    inputs: List[DiscoveredInput] = field(default_factory=list)
    skipped: List[Dict[str, str]] = field(default_factory=list)
    blocked: List[Dict[str, str]] = field(default_factory=list)
    request_count: int = 0
    duration_seconds: float = 0.0
    headers_by_url: Dict[str, Dict[str, str]] = field(default_factory=dict)


class _LinkFormParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.links: List[str] = []
        self.forms: List[Tuple[str, str, Dict[str, str]]] = []
        self._form: Optional[Tuple[str, str, Dict[str, str]]] = None

    def handle_starttag(self, tag, attrs):
        values = {str(k).lower(): (v or "") for k, v in attrs}
        if tag == "a" and values.get("href"):
            self.links.append(values["href"])
        elif tag == "form":
            method = values.get("method", "get").upper()
            if method not in {"GET", "POST"}:
                method = "GET"
            self._form = (method, values.get("action", ""), {})
        elif tag in {"input", "textarea", "select"} and self._form is not None:
            name = values.get("name", "").strip()
            input_type = values.get("type", "text").lower()
            if name and input_type not in {"submit", "button", "image", "file", "password"}:
                self._form[2][name] = values.get("value", "")

    def handle_endtag(self, tag):
        if tag == "form" and self._form is not None:
            self.forms.append(self._form)
            self._form = None


def _normalize(url: str) -> str:
    clean, _fragment = urldefrag(url.strip())
    return clean


class BoundedCrawler(BaseVulnerabilityAdapter):
    """Same-origin crawler using the shared scope, budget, and request engine."""

    def __init__(
        self,
        request_engine,
        scope_engine,
        *,
        budget_manager,
        scan_id: str,
        max_concurrent_requests: int = 3,
        limits: Optional[CrawlLimits] = None,
    ):
        super().__init__(
            request_engine,
            scope_engine,
            max_concurrent_requests=max_concurrent_requests,
            budget_manager=budget_manager,
            scan_id=scan_id,
        )
        self.limits = limits or CrawlLimits()

    async def crawl(self, start_url: str) -> CrawlResult:
        started = time.monotonic()
        result = CrawlResult(start_url=start_url)
        try:
            origin = target_origin(start_url)
        except Exception as exc:
            result.blocked.append({"url": start_url, "reason": str(exc)})
            result.duration_seconds = time.monotonic() - started
            return result
        if not self._is_authorized(start_url, "GET"):
            result.blocked.append(
                {"url": start_url, "reason": "start URL rejected by scope"}
            )
            result.duration_seconds = time.monotonic() - started
            return result

        queue: deque[Tuple[str, int]] = deque([(_normalize(start_url), 0)])
        queued: Set[str] = {_normalize(start_url)}
        visited: Set[str] = set()
        input_keys: Set[Tuple[str, str, Tuple[str, ...]]] = set()

        def add_input(url: str, method: str, params: Dict[str, str], source: str) -> None:
            if not params:
                return
            key = (url, method, tuple(sorted(params)))
            if key in input_keys:
                return
            input_keys.add(key)
            result.inputs.append(
                DiscoveredInput(url=url, method=method, parameters=dict(params), source=source)
            )

        while queue and len(visited) < self.limits.max_pages:
            if time.monotonic() - started >= self.limits.max_seconds:
                result.skipped.append(
                    {"url": queue[0][0], "reason": "crawl time limit reached"}
                )
                break
            url, depth = queue.popleft()
            if url in visited:
                continue
            if target_origin(url) != origin:
                result.skipped.append({"url": url, "reason": "cross-origin link not followed"})
                continue
            if not self._is_authorized(url, "GET"):
                result.blocked.append({"url": url, "reason": "URL rejected by scope"})
                continue
            visited.add(url)
            outcome = await self.execute_request(TestRequest(url=url, method="GET"))
            result.request_count += 1
            response = outcome.response
            if response is None or not response.completed_exchange:
                result.blocked.append(
                    {
                        "url": url,
                        "reason": outcome.reason or "crawl request did not complete",
                    }
                )
                continue
            result.pages.append(url)
            result.headers_by_url[url] = dict(response.headers or {})
            parsed = urlparse(url)
            query_params = dict(parse_qsl(parsed.query, keep_blank_values=True))
            endpoint = parsed._replace(query="", fragment="").geturl()
            add_input(endpoint, "GET", query_params, "query")

            content_type = (response.headers or {}).get("content-type", "")
            if "html" not in content_type.lower() and "<html" not in (response.body or "")[:200].lower():
                continue
            parser = _LinkFormParser()
            try:
                parser.feed(response.body or "")
            except Exception:
                continue
            for method, action, fields in parser.forms:
                form_url = _normalize(urljoin(url, action or url))
                if target_origin(form_url) != origin:
                    result.skipped.append(
                        {"url": form_url, "reason": "cross-origin form not followed"}
                    )
                    continue
                if not self._is_authorized(form_url, method):
                    result.blocked.append(
                        {"url": form_url, "reason": f"{method} form rejected by scope"}
                    )
                    continue
                form_endpoint = urlparse(form_url)._replace(query="", fragment="").geturl()
                add_input(form_endpoint, method, fields, "form")
                if method == "GET" and depth < self.limits.max_depth:
                    candidate = form_url
                    if candidate not in queued and candidate not in visited:
                        queued.add(candidate)
                        queue.append((candidate, depth + 1))
            if depth >= self.limits.max_depth:
                continue
            for href in parser.links:
                candidate = _normalize(urljoin(url, href))
                if not candidate.lower().startswith(("http://", "https://")):
                    continue
                try:
                    candidate_origin = target_origin(candidate)
                except Exception:
                    result.skipped.append({"url": candidate, "reason": "invalid link"})
                    continue
                if candidate_origin != origin:
                    result.skipped.append(
                        {"url": candidate, "reason": "cross-origin link not followed"}
                    )
                    continue
                if candidate in queued or candidate in visited:
                    continue
                queued.add(candidate)
                queue.append((candidate, depth + 1))

        if queue and len(visited) >= self.limits.max_pages:
            result.skipped.append(
                {"url": queue[0][0], "reason": "crawl page limit reached"}
            )
        result.duration_seconds = time.monotonic() - started
        return result
