"""Sprint 2 usable authorized scanner entry point.

This module composes existing components only: bounded crawler, WAF detector,
passive backend fingerprinting, SQLi/XSS detectors, deterministic verification
through AssessmentOrchestrator, lifecycle persistence, and reporting.
"""
from __future__ import annotations

import asyncio
import csv
import json
import time
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

from adapters.adapter2.backend import BackendFingerprinter
from adapters.adapter2.budget import BudgetManager
from adapters.adapter2.context import create_context
from adapters.adapter2.crawler import BoundedCrawler, CrawlLimits, CrawlResult
from adapters.adapter2.models import TestOutcome
from adapters.adapter2.orchestrator import AssessmentOrchestrator
from adapters.adapter2.request import RequestConfig, RequestEngine
from adapters.adapter2.scope import ScopeEngine
from adapters.adapter2.sqli import SQLiDetector
from adapters.adapter2.waf import WAFDetector
from adapters.adapter2.xss import XSSDetector
from config import Settings
from core_engine import FindingsPipeline
from reporting.reporter import Reporter


class AuthorizationError(ValueError):
    """Raised before any network access when authorization is not explicit."""


@dataclass
class ScanOptions:
    target_url: str
    authorized: bool = False
    allowed_hosts: Optional[List[str]] = None
    allowed_path_prefixes: List[str] = field(default_factory=lambda: ["/"])
    max_pages: int = 25
    max_depth: int = 2
    max_requests: int = 300
    max_seconds: float = 180.0
    crawl_seconds: float = 60.0
    project_id: str = "ai-look"
    scan_id: Optional[str] = None
    allow_private_ips: bool = False
    include_waf: bool = True


@dataclass
class ScanRunResult:
    report: Dict[str, Any]
    json_path: Optional[str] = None
    csv_path: Optional[str] = None


def _scope_for(options: ScanOptions) -> ScopeEngine:
    if not options.authorized:
        raise AuthorizationError(
            "explicit authorization is required (--authorized or authorized=True)"
        )
    parsed = urlparse(options.target_url)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise AuthorizationError("target must be an http(s) URL with a host")
    if parsed.username or parsed.password or "@" in (parsed.netloc or ""):
        raise AuthorizationError("target URL must not contain userinfo")
    hosts = options.allowed_hosts or [parsed.hostname]
    normalized_hosts = {host.rstrip(".").lower() for host in hosts}
    if parsed.hostname.rstrip(".").lower() not in normalized_hosts:
        raise AuthorizationError("target host is outside the explicit allowed_hosts scope")
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    return ScopeEngine(
        allowed_hosts=normalized_hosts,
        allowed_schemes={parsed.scheme},
        allowed_ports={port},
        allowed_path_prefixes=tuple(options.allowed_path_prefixes or ["/"]),
        allowed_methods={"GET", "POST"},
    )


async def run_scan(
    options: ScanOptions,
    *,
    settings: Optional[Settings] = None,
    pipeline: Optional[FindingsPipeline] = None,
    request_engine: Optional[RequestEngine] = None,
    json_path: Optional[str] = None,
    csv_path: Optional[str] = None,
) -> ScanRunResult:
    """Run one authorized scan. No network access occurs before scope checks."""
    started = time.monotonic()
    scope = _scope_for(options)
    if not scope.is_authorized(options.target_url, "GET"):
        raise AuthorizationError("target URL is outside the configured scope")
    if options.max_requests <= 0 or options.max_seconds <= 0:
        raise AuthorizationError("request/time budgets must be positive")

    scan_id = options.scan_id or f"scan-{uuid.uuid4().hex[:12]}"
    scan_date = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    budget = BudgetManager(options.max_requests)
    own_engine = request_engine is None
    engine = request_engine or RequestEngine(
        scope,
        config=RequestConfig(
            allow_private_ips=options.allow_private_ips,
            read_timeout=min(15.0, options.max_seconds),
            follow_redirects=False,
        ),
    )
    own_pipeline = pipeline is None
    if pipeline is None:
        pipeline = (
            FindingsPipeline.from_settings(settings)
            if settings is not None
            else FindingsPipeline(enable_ai=False)
        )
    browser_disable = bool(
        settings.scan.browser_disable_sandbox_for_dev
        if settings is not None
        else getattr(pipeline, "browser_disable_sandbox_for_dev", False)
    )
    concurrency = settings.scan.max_concurrency if settings is not None else 3
    context = create_context(
        project_id=options.project_id,
        scan_id=scan_id,
        scan_date=scan_date,
        target_url=options.target_url,
        scope=scope,
        request_engine=engine,
        budget_manager=budget,
        browser_disable_sandbox_for_dev=browser_disable,
    )
    orchestrator = AssessmentOrchestrator(context, pipeline, Reporter())
    crawl = CrawlResult(start_url=options.target_url)
    skipped: List[Dict[str, str]] = []
    blocked: List[Dict[str, str]] = []
    fingerprint_signals: List[Dict[str, str]] = []
    discovery_summary: Dict[str, Any] = {}

    try:
        async with asyncio.timeout(options.max_seconds):
            crawler = BoundedCrawler(
                engine,
                scope,
                budget_manager=budget,
                scan_id=scan_id,
                max_concurrent_requests=concurrency,
                limits=CrawlLimits(
                    max_pages=options.max_pages,
                    max_depth=options.max_depth,
                    max_seconds=min(options.crawl_seconds, options.max_seconds),
                ),
            )
            crawl = await crawler.crawl(options.target_url)
            discovery_summary = orchestrator.ingest_crawl_result(crawl)
            skipped.extend(crawl.skipped)
            blocked.extend(crawl.blocked)

            fingerprinter = BackendFingerprinter()
            for url, headers in crawl.headers_by_url.items():
                response = type("Response", (), {"headers": headers})()
                for signal in await fingerprinter.detect(response):
                    fingerprint_signals.append(
                        {"url": url, **asdict(signal)}
                    )

            if options.include_waf:
                waf = WAFDetector(
                    engine,
                    scope,
                    budget_manager=budget,
                    scan_id=scan_id,
                    max_concurrent_requests=concurrency,
                )
                waf_result = await waf.scan(options.target_url)
                orchestrator.add_result(
                    "WAF",
                    waf_result,
                    target=options.target_url,
                    finding_type="WAF_DETECTED",
                    parameter="",
                    method="GET",
                    test_family="WAF",
                )

            sqli = SQLiDetector(
                engine,
                scope,
                enable_time_based=False,
                enable_union_based=False,
                budget_manager=budget,
                scan_id=scan_id,
                max_concurrent_requests=concurrency,
            )
            xss = XSSDetector(
                engine,
                scope,
                budget_manager=budget,
                scan_id=scan_id,
                max_concurrent_requests=concurrency,
            )
            seen_inputs = set()
            for discovered in crawl.inputs:
                key = (
                    discovered.url,
                    discovered.method,
                    tuple(sorted(discovered.parameters.items())),
                )
                if key in seen_inputs:
                    continue
                seen_inputs.add(key)
                if discovered.method != "GET":
                    skipped.append(
                        {
                            "url": discovered.url,
                            "reason": "POST form discovered; Sprint 2 verification supports GET query inputs only",
                        }
                    )
                    continue
                await orchestrator.assess_sqli(
                    sqli,
                    discovered.parameters,
                    target_url=discovered.url,
                )
                await orchestrator.assess_xss(
                    xss,
                    discovered.parameters,
                    target_url=discovered.url,
                )
            assessment = await orchestrator.finalize()
    except TimeoutError:
        # Finalize what was collected so timeout is explicit coverage, not a
        # silent partial success. If finalize itself cannot run, surface it.
        assessment = await orchestrator.finalize()
        blocked.append({"url": options.target_url, "reason": "scan time budget reached"})
    finally:
        if own_engine:
            await engine.aclose()
        if own_pipeline:
            await pipeline.close()

    duration = time.monotonic() - started
    budget_stats = budget.stats(scan_id)
    request_count = sum(item["used"] for item in budget_stats.values())
    coverage = [record.model_dump(mode="json") for record in assessment.coverage_records]
    report: Dict[str, Any] = {
        "project_id": options.project_id,
        "scan_id": scan_id,
        "target": options.target_url,
        "authorized": True,
        "duration_seconds": round(duration, 3),
        "request_count": request_count,
        "budget": budget_stats,
        "crawl": {
            "pages": crawl.pages,
            "inputs": [asdict(item) for item in crawl.inputs],
            "request_count": crawl.request_count,
            "duration_seconds": round(crawl.duration_seconds, 3),
        },
        "backend_fingerprint": fingerprint_signals,
        "findings": [finding.model_dump(mode="json") for finding in assessment.findings],
        "candidates": [
            asdict(candidate) for candidate in assessment.candidates
        ],
        "coverage_records": coverage,
        "coverage_outcome": assessment.coverage_outcome.value,
        "verification_reports": [
            report.model_dump(mode="json")
            if hasattr(report, "model_dump")
            else asdict(report)
            for report in assessment.verification_reports
        ],
        "xss_verification_reports": [
            report.model_dump(mode="json")
            if hasattr(report, "model_dump")
            else asdict(report)
            for report in assessment.xss_verification_reports
        ],
        "skipped": skipped,
        "blocked": blocked,
        "discovery": discovery_summary or assessment.discovery_summary,
        "assets": [a.to_dict() for a in assessment.assets],
        "exploration_ledger": assessment.exploration_ledger,
        "enrichment": assessment.enrichment_summary,
        "planner_context": assessment.planner_context,
        "reason": assessment.reason,
        "evidence_count": assessment.evidence_count,
    }
    if json_path:
        path = Path(json_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(report, indent=2, default=str), encoding="utf-8")
    if csv_path:
        path = Path(csv_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        fields = [
            "id", "type", "target", "parameter", "method", "severity",
            "confidence", "risk_score", "priority_score", "priority_reasons",
            "status", "observation_status", "ml_class", "ml_confidence",
            "ml_false_positive_risk", "ml_priority_adjustment", "ml_model_version",
        ]
        with path.open("w", newline="", encoding="utf-8") as handle:
            writer = csv.DictWriter(handle, fieldnames=fields)
            writer.writeheader()
            for finding in assessment.findings:
                row = finding.model_dump(mode="json")
                row["priority_reasons"] = "; ".join(finding.priority_reasons)
                writer.writerow({key: row.get(key) for key in fields})
    return ScanRunResult(report=report, json_path=json_path, csv_path=csv_path)
