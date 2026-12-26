"""Passive Browser Traffic Intelligence & Application State Graph (Phase 22).

Strictly passive and zero-network:
- Ingests HAR archives and Playwright network/navigation event logs.
- Redacts cookies, auth headers, tokens, query values, and sensitive form/JSON
  values BEFORE creating persisted records or writing to SQLite.
- Normalizes numeric/UUID API path segments into operation groups.
- Generates scope-validated exploration task drafts for MissionController.
- Passive observation NEVER proves a vulnerability.
"""
from __future__ import annotations

import hashlib
import json
import re
import threading
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple
from urllib.parse import parse_qsl, urljoin, urlsplit

import aiosqlite

from adapters.shared.ai.secrets import register_redaction_secret

from .assets import AssetInventory, AssetScopeStatus, DiscoverySource
from .data_envelope import sanitize_utf8_text
from .exposure_assessor import _is_spa_shell

_SENSITIVE_HEADERS = frozenset({
    "authorization", "cookie", "set-cookie", "proxy-authorization",
    "x-auth-token", "x-api-key", "x-csrf-token", "x-xsrf-token",
})
_SENSITIVE_PARAM_TOKENS = (
    "pass", "pwd", "secret", "token", "auth", "jwt", "session", "sid",
    "api_key", "apikey", "key", "credit", "card", "ssn", "csrf", "xsrf",
)
_UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_NUM_RE = re.compile(r"^\d+$")
_HEX_ID_RE = re.compile(r"^[0-9a-fA-F]{16,}$")
_STATIC_EXTS = (".js", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".woff", ".woff2", ".map")


def _utc_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


class ResponseKind(str, Enum):
    HTML_DOCUMENT = "HTML_DOCUMENT"
    SPA_SHELL = "SPA_SHELL"
    JSON_API = "JSON_API"
    GRAPHQL = "GRAPHQL"
    REDIRECT = "REDIRECT"
    STATIC_ASSET = "STATIC_ASSET"
    ERROR = "ERROR"
    OTHER = "OTHER"


class AccessVisibility(str, Enum):
    PUBLIC = "PUBLIC"
    AUTHENTICATED = "AUTHENTICATED"
    ROLE_SPECIFIC = "ROLE_SPECIFIC"
    SESSION_SPECIFIC = "SESSION_SPECIFIC"


class AppNodeKind(str, Enum):
    PAGE = "PAGE"
    FORM = "FORM"
    API_ENDPOINT = "API_ENDPOINT"
    API_OPERATION_GROUP = "API_OPERATION_GROUP"
    AUTH_SESSION = "AUTH_SESSION"
    IDENTITY_ROLE = "IDENTITY_ROLE"
    RESOURCE = "RESOURCE"
    PARAMETER = "PARAMETER"


class AppEdgeKind(str, Enum):
    NAVIGATES_TO = "NAVIGATES_TO"
    SUBMITS_TO = "SUBMITS_TO"
    CALLS_API = "CALLS_API"
    REDIRECTS_TO = "REDIRECTS_TO"
    REQUIRES_AUTH = "REQUIRES_AUTH"
    OBSERVED_AS_ROLE = "OBSERVED_AS_ROLE"
    EXPOSES_PARAMETER = "EXPOSES_PARAMETER"
    MANAGES_RESOURCE = "MANAGES_RESOURCE"
    SUPPORTED_BY_EVIDENCE = "SUPPORTED_BY_EVIDENCE"


def normalize_api_path_template(path: str) -> str:
    """Collapse numeric, UUID, and long hex resource IDs into ``{id}``."""
    parts = [p for p in (path or "/").split("/") if p]
    norm: List[str] = []
    for seg in parts:
        if _NUM_RE.match(seg) or _UUID_RE.match(seg) or _HEX_ID_RE.match(seg):
            norm.append("{id}")
        else:
            norm.append(seg)
    return "/" + "/".join(norm)


def _register_sensitive_secret(val: str) -> None:
    clean = str(val or "").strip()
    if len(clean) >= 4:
        register_redaction_secret(clean)
        if clean.lower().startswith("bearer "):
            tok = clean.split(" ", 1)[1].strip()
            if len(tok) >= 4:
                register_redaction_secret(tok)


def _extract_body_param_names(post_data: Any) -> Tuple[str, ...]:
    """Extract parameter/key names ONLY from form or JSON bodies; scrub sensitive values."""
    if not isinstance(post_data, dict):
        return ()
    names: List[str] = []
    for param in post_data.get("params") or []:
        if isinstance(param, dict):
            k = str(param.get("name") or "").strip()
            v = str(param.get("value") or "")
            if k:
                names.append(sanitize_utf8_text(k, max_length=64))
                if any(tok in k.lower() for tok in _SENSITIVE_PARAM_TOKENS):
                    _register_sensitive_secret(v)
    raw_text = str(post_data.get("text") or "").strip()
    mime = str(post_data.get("mimeType") or "").lower()
    if raw_text:
        if "json" in mime or raw_text.startswith("{"):
            try:
                parsed = json.loads(raw_text)
                if isinstance(parsed, dict):
                    for k, v in parsed.items():
                        ks = str(k).strip()
                        if ks:
                            names.append(sanitize_utf8_text(ks, max_length=64))
                            if isinstance(v, str) and any(tok in ks.lower() for tok in _SENSITIVE_PARAM_TOKENS):
                                _register_sensitive_secret(v)
            except ValueError:
                pass
        elif "form" in mime or "=" in raw_text:
            for k, v in parse_qsl(raw_text, keep_blank_values=True):
                if k.strip():
                    names.append(sanitize_utf8_text(k.strip(), max_length=64))
                    if any(tok in k.lower() for tok in _SENSITIVE_PARAM_TOKENS):
                        _register_sensitive_secret(v)
    return tuple(sorted(dict.fromkeys(names)))


def _classify_response(path: str, status: int, content_type: str, body: str = "") -> ResponseKind:
    lower_p = (path or "").lower()
    lower_ct = (content_type or "").lower()
    if 300 <= status < 400:
        return ResponseKind.REDIRECT
    if lower_p.endswith(_STATIC_EXTS):
        return ResponseKind.STATIC_ASSET
    if "graphql" in lower_p and "json" in lower_ct:
        return ResponseKind.GRAPHQL
    if "json" in lower_ct:
        return ResponseKind.JSON_API
    if body and _is_spa_shell(body):
        return ResponseKind.SPA_SHELL
    if "html" in lower_ct:
        return ResponseKind.HTML_DOCUMENT
    if status >= 400:
        return ResponseKind.ERROR
    return ResponseKind.OTHER


def _origin_of(parts) -> str:
    scheme = (parts.scheme or "http").lower()
    host = (parts.hostname or "").rstrip(".").lower()
    port = parts.port
    default_port = 443 if scheme == "https" else 80
    effective = port if port is not None else default_port
    return f"{scheme}://{host}" if effective == default_port else f"{scheme}://{host}:{effective}"


@dataclass(frozen=True)
class TrafficObservation:
    observation_id: str
    method: str
    origin: str
    path: str
    path_template: str
    query_param_names: Tuple[str, ...]
    body_param_names: Tuple[str, ...]
    request_content_type: str
    response_content_type: str
    response_kind: ResponseKind
    status_code: int
    redirect_target_path: Optional[str]
    initiator_path: Optional[str]
    navigation_kind: str
    identity_id: str
    role: str
    elapsed_ms: float
    scope_status: str
    has_auth_signal: bool = False
    observed_at: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "observation_id": self.observation_id,
            "method": self.method,
            "origin": self.origin,
            "path": self.path,
            "path_template": self.path_template,
            "query_param_names": list(self.query_param_names),
            "body_param_names": list(self.body_param_names),
            "request_content_type": self.request_content_type,
            "response_content_type": self.response_content_type,
            "response_kind": self.response_kind.value,
            "status_code": self.status_code,
            "redirect_target_path": self.redirect_target_path,
            "initiator_path": self.initiator_path,
            "navigation_kind": self.navigation_kind,
            "identity_id": self.identity_id,
            "role": self.role,
            "elapsed_ms": self.elapsed_ms,
            "scope_status": self.scope_status,
            "has_auth_signal": self.has_auth_signal,
            "observed_at": self.observed_at,
        }


def _compute_obs_id(method: str, origin: str, path: str, qnames: Sequence[str], bnames: Sequence[str], status: int, identity: str) -> str:
    payload = [method, origin, path, sorted(qnames), sorted(bnames), status, identity]
    return hashlib.sha256(json.dumps(payload, separators=(",", ":")).encode("utf-8")).hexdigest()[:24]


class GovernedTrafficRecorder:
    """Passively parses HAR / Playwright event logs with strict secret redaction."""

    def __init__(self, scope_engine: Any = None) -> None:
        self.scope_engine = scope_engine

    def _scope_status(self, url: str, method: str) -> str:
        if self.scope_engine is None:
            return AssetScopeStatus.UNVERIFIED.value
        try:
            return AssetScopeStatus.AUTHORIZED.value if self.scope_engine.is_authorized(url, method) else AssetScopeStatus.OUT_OF_SCOPE.value
        except Exception:
            return AssetScopeStatus.OUT_OF_SCOPE.value

    def _build_observation(
        self,
        *,
        method: str,
        url: str,
        req_headers: Sequence[Dict[str, Any]],
        resp_headers: Sequence[Dict[str, Any]],
        status_code: int,
        post_data: Any = None,
        response_body: str = "",
        initiator_url: str = "",
        navigation_kind: str = "fetch",
        identity_id: str = "anonymous",
        role: str = "anonymous",
        elapsed_ms: float = 0.0,
    ) -> Optional[TrafficObservation]:
        parts = urlsplit(str(url or "").strip())
        if parts.scheme.lower() not in ("http", "https") or not parts.hostname:
            return None
        clean_method = str(method or "GET").upper()
        origin = _origin_of(parts)
        path = parts.path or "/"
        base_url = f"{origin}{path}"

        # Scrub query values immediately; retain parameter names only.
        q_names: List[str] = []
        for k, v in parse_qsl(parts.query, keep_blank_values=True):
            if k.strip():
                q_names.append(sanitize_utf8_text(k.strip(), max_length=64))
                if any(tok in k.lower() for tok in _SENSITIVE_PARAM_TOKENS):
                    _register_sensitive_secret(v)
        q_tuple = tuple(sorted(dict.fromkeys(q_names)))

        # Scrub sensitive headers immediately; register values for redaction.
        req_ct = ""
        has_auth = False
        for h in req_headers or ():
            name = str(h.get("name") or "").lower().strip()
            val = str(h.get("value") or "")
            if name == "content-type":
                req_ct = sanitize_utf8_text(val.split(";", 1)[0], max_length=64)
            if name in _SENSITIVE_HEADERS and val:
                has_auth = True
                _register_sensitive_secret(val)

        resp_ct = ""
        redir_path: Optional[str] = None
        for h in resp_headers or ():
            name = str(h.get("name") or "").lower().strip()
            val = str(h.get("value") or "")
            if name == "content-type":
                resp_ct = sanitize_utf8_text(val.split(";", 1)[0], max_length=64)
            elif name == "location" and val:
                loc_parts = urlsplit(urljoin(base_url, val))
                redir_path = loc_parts.path or "/"
            elif name in _SENSITIVE_HEADERS and val:
                _register_sensitive_secret(val)

        b_tuple = _extract_body_param_names(post_data)
        init_path: Optional[str] = None
        if initiator_url:
            init_parts = urlsplit(str(initiator_url))
            if init_parts.path:
                init_path = init_parts.path

        resp_kind = _classify_response(path, int(status_code or 0), resp_ct, response_body)
        scope_st = self._scope_status(base_url, clean_method)
        obs_id = _compute_obs_id(clean_method, origin, path, q_tuple, b_tuple, int(status_code or 0), identity_id)
        return TrafficObservation(
            observation_id=obs_id,
            method=clean_method,
            origin=origin,
            path=path,
            path_template=normalize_api_path_template(path),
            query_param_names=q_tuple,
            body_param_names=b_tuple,
            request_content_type=req_ct,
            response_content_type=resp_ct,
            response_kind=resp_kind,
            status_code=int(status_code or 0),
            redirect_target_path=redir_path,
            initiator_path=init_path,
            navigation_kind=sanitize_utf8_text(navigation_kind, max_length=32),
            identity_id=sanitize_utf8_text(identity_id, max_length=64),
            role=sanitize_utf8_text(role, max_length=64),
            elapsed_ms=max(0.0, float(elapsed_ms or 0.0)),
            scope_status=scope_st,
            has_auth_signal=has_auth,
            observed_at=_utc_iso(),
        )

    def ingest_har(
        self,
        har_data: Dict[str, Any],
        *,
        identity_id: str = "anonymous",
        role: str = "anonymous",
    ) -> List[TrafficObservation]:
        entries = (har_data.get("log") or {}).get("entries") or []
        seen: Set[str] = set()
        results: List[TrafficObservation] = []
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            req = entry.get("request") or {}
            resp = entry.get("response") or {}
            content = resp.get("content") or {}
            init = entry.get("_initiator") or {}
            init_url = init.get("url") if isinstance(init, dict) else ""
            obs = self._build_observation(
                method=req.get("method", "GET"),
                url=req.get("url", ""),
                req_headers=req.get("headers") or (),
                resp_headers=resp.get("headers") or (),
                status_code=int(resp.get("status") or 0),
                post_data=req.get("postData"),
                response_body=str(content.get("text") or "")[:4096],
                initiator_url=str(init_url or ""),
                navigation_kind=str(entry.get("_resourceType") or "fetch"),
                identity_id=identity_id,
                role=role,
                elapsed_ms=float(entry.get("time") or 0.0),
            )
            if obs is not None and obs.observation_id not in seen:
                seen.add(obs.observation_id)
                results.append(obs)
        return results

    def ingest_playwright_events(
        self,
        events: Sequence[Dict[str, Any]],
        *,
        identity_id: str = "anonymous",
        role: str = "anonymous",
    ) -> List[TrafficObservation]:
        seen: Set[str] = set()
        results: List[TrafficObservation] = []
        for ev in events:
            if not isinstance(ev, dict):
                continue
            req_hdrs = [{"name": k, "value": v} for k, v in (ev.get("request_headers") or {}).items()]
            resp_hdrs = [{"name": k, "value": v} for k, v in (ev.get("response_headers") or {}).items()]
            obs = self._build_observation(
                method=ev.get("method", "GET"),
                url=ev.get("url", ""),
                req_headers=req_hdrs,
                resp_headers=resp_hdrs,
                status_code=int(ev.get("status") or 0),
                post_data=ev.get("post_data"),
                response_body=str(ev.get("body_preview") or "")[:4096],
                initiator_url=str(ev.get("initiator_url") or ""),
                navigation_kind=str(ev.get("resource_type") or "document"),
                identity_id=identity_id,
                role=role,
                elapsed_ms=float(ev.get("elapsed_ms") or 0.0),
            )
            if obs is not None and obs.observation_id not in seen:
                seen.add(obs.observation_id)
                results.append(obs)
        return results


@dataclass(frozen=True)
class AppGraphNode:
    node_id: str
    kind: AppNodeKind
    label: str
    origin: str = ""
    path: str = ""
    method: str = ""
    visibility: AccessVisibility = AccessVisibility.PUBLIC
    roles_seen: Tuple[str, ...] = ()
    identities_seen: Tuple[str, ...] = ()
    statuses_seen: Tuple[int, ...] = ()
    response_kind: str = ""
    scope_status: str = AssetScopeStatus.UNVERIFIED.value

    def to_dict(self) -> Dict[str, Any]:
        return {
            "node_id": self.node_id,
            "kind": self.kind.value,
            "label": self.label,
            "origin": self.origin,
            "path": self.path,
            "method": self.method,
            "visibility": self.visibility.value,
            "roles_seen": list(self.roles_seen),
            "identities_seen": list(self.identities_seen),
            "statuses_seen": list(self.statuses_seen),
            "response_kind": self.response_kind,
            "scope_status": self.scope_status,
        }


@dataclass(frozen=True)
class AppGraphEdge:
    source_id: str
    relation: AppEdgeKind
    target_id: str

    def to_dict(self) -> Dict[str, Any]:
        return {"source_id": self.source_id, "relation": self.relation.value, "target_id": self.target_id}


def _app_node_id(kind: AppNodeKind, key: str) -> str:
    return hashlib.sha256(f"{kind.value}|{key}".encode("utf-8")).hexdigest()[:24]


class ApplicationStateGraph:
    """In-memory + SQLite-persistable graph linking pages, APIs, roles, and parameters."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._nodes: Dict[str, AppGraphNode] = {}
        self._edges: Set[Tuple[str, AppEdgeKind, str]] = set()
        self._observations: Dict[str, TrafficObservation] = {}

    def _upsert_node(
        self,
        kind: AppNodeKind,
        key: str,
        label: str,
        *,
        origin: str = "",
        path: str = "",
        method: str = "",
        role: str = "",
        identity: str = "",
        status: Optional[int] = None,
        response_kind: str = "",
        scope_status: str = AssetScopeStatus.UNVERIFIED.value,
    ) -> AppGraphNode:
        nid = _app_node_id(kind, key)
        existing = self._nodes.get(nid)
        roles = set(existing.roles_seen) if existing else set()
        idents = set(existing.identities_seen) if existing else set()
        statuses = set(existing.statuses_seen) if existing else set()
        if role:
            roles.add(role)
        if identity:
            idents.add(identity)
        if status is not None and status > 0:
            statuses.add(int(status))
        vis = _infer_visibility(roles, idents, statuses)
        node = AppGraphNode(
            node_id=nid,
            kind=kind,
            label=label,
            origin=origin or (existing.origin if existing else ""),
            path=path or (existing.path if existing else ""),
            method=method or (existing.method if existing else ""),
            visibility=vis,
            roles_seen=tuple(sorted(roles)),
            identities_seen=tuple(sorted(idents)),
            statuses_seen=tuple(sorted(statuses)),
            response_kind=response_kind or (existing.response_kind if existing else ""),
            scope_status=scope_status if scope_status != AssetScopeStatus.UNVERIFIED.value else (existing.scope_status if existing else scope_status),
        )
        self._nodes[nid] = node
        return node

    def _add_edge(self, src: str, rel: AppEdgeKind, dst: str) -> None:
        self._edges.add((src, rel, dst))

    def ingest_observations(
        self,
        observations: Iterable[TrafficObservation],
        *,
        inventory: Optional[AssetInventory] = None,
    ) -> int:
        added = 0
        with self._lock:
            for obs in observations:
                if obs.observation_id in self._observations:
                    continue
                self._observations[obs.observation_id] = obs
                added += 1

                is_api = obs.response_kind in (ResponseKind.JSON_API, ResponseKind.GRAPHQL) or "/api/" in obs.path.lower() or "/rest/" in obs.path.lower()
                primary_kind = AppNodeKind.API_ENDPOINT if is_api else AppNodeKind.PAGE
                primary = self._upsert_node(
                    primary_kind,
                    f"{obs.method}|{obs.origin}|{obs.path}",
                    f"{obs.method} {obs.path}",
                    origin=obs.origin,
                    path=obs.path,
                    method=obs.method,
                    role=obs.role,
                    identity=obs.identity_id,
                    status=obs.status_code,
                    response_kind=obs.response_kind.value,
                    scope_status=obs.scope_status,
                )

                role_node = self._upsert_node(AppNodeKind.IDENTITY_ROLE, obs.role, f"role:{obs.role}", role=obs.role, identity=obs.identity_id)
                self._add_edge(primary.node_id, AppEdgeKind.OBSERVED_AS_ROLE, role_node.node_id)

                if obs.has_auth_signal or obs.status_code in (401, 403):
                    sess_node = self._upsert_node(AppNodeKind.AUTH_SESSION, f"{obs.origin}|{obs.identity_id}", f"session:{obs.identity_id}", origin=obs.origin, identity=obs.identity_id, role=obs.role)
                    self._add_edge(primary.node_id, AppEdgeKind.REQUIRES_AUTH, sess_node.node_id)

                if is_api or obs.path_template != obs.path:
                    grp = self._upsert_node(
                        AppNodeKind.API_OPERATION_GROUP,
                        f"{obs.method}|{obs.origin}|{obs.path_template}",
                        f"{obs.method} {obs.path_template}",
                        origin=obs.origin,
                        path=obs.path_template,
                        method=obs.method,
                        role=obs.role,
                        identity=obs.identity_id,
                        status=obs.status_code,
                        scope_status=obs.scope_status,
                    )
                    self._add_edge(grp.node_id, AppEdgeKind.MANAGES_RESOURCE, primary.node_id)

                if obs.initiator_path:
                    init_node = self._upsert_node(AppNodeKind.PAGE, f"GET|{obs.origin}|{obs.initiator_path}", f"GET {obs.initiator_path}", origin=obs.origin, path=obs.initiator_path, method="GET")
                    rel = AppEdgeKind.CALLS_API if is_api else (AppEdgeKind.SUBMITS_TO if obs.method != "GET" else AppEdgeKind.NAVIGATES_TO)
                    self._add_edge(init_node.node_id, rel, primary.node_id)

                if obs.redirect_target_path:
                    dest_node = self._upsert_node(AppNodeKind.PAGE, f"GET|{obs.origin}|{obs.redirect_target_path}", f"GET {obs.redirect_target_path}", origin=obs.origin, path=obs.redirect_target_path, method="GET")
                    self._add_edge(primary.node_id, AppEdgeKind.REDIRECTS_TO, dest_node.node_id)

                for pname in (*obs.query_param_names, *obs.body_param_names):
                    loc = "QUERY" if pname in obs.query_param_names else "BODY"
                    pnode = self._upsert_node(AppNodeKind.PARAMETER, f"{obs.method}|{obs.origin}|{obs.path}|{loc}|{pname}", f"{pname} ({loc})", origin=obs.origin, path=obs.path, method=obs.method)
                    self._add_edge(primary.node_id, AppEdgeKind.EXPOSES_PARAMETER, pnode.node_id)

                if inventory is not None and obs.scope_status == AssetScopeStatus.AUTHORIZED.value:
                    full_url = f"{obs.origin}{obs.path}"
                    inventory.register_url_hierarchy(
                        full_url, method=obs.method,
                        discovery_source=DiscoverySource.PASSIVE_HTTP,
                        provenance="Phase 22 passive traffic observation",
                    )
                    for qn in obs.query_param_names:
                        inventory.register_parameter(
                            full_url, qn, method=obs.method, parameter_location="QUERY",
                            discovery_source=DiscoverySource.PASSIVE_HTTP,
                            provenance="Phase 22 passive traffic query parameter",
                        )
        return added

    def nodes(self, kind: Optional[AppNodeKind] = None) -> List[AppGraphNode]:
        with self._lock:
            vals = list(self._nodes.values())
            return [n for n in vals if n.kind == kind] if kind is not None else vals

    def edges(self) -> List[AppGraphEdge]:
        with self._lock:
            return [AppGraphEdge(s, r, t) for s, r, t in sorted(self._edges, key=lambda x: (x[0], x[1].value, x[2]))]

    def summary(self) -> Dict[str, Any]:
        with self._lock:
            by_kind: Dict[str, int] = {}
            by_vis: Dict[str, int] = {}
            for n in self._nodes.values():
                by_kind[n.kind.value] = by_kind.get(n.kind.value, 0) + 1
                if n.kind in (AppNodeKind.PAGE, AppNodeKind.API_ENDPOINT):
                    by_vis[n.visibility.value] = by_vis.get(n.visibility.value, 0) + 1
            return {
                "observation_count": len(self._observations),
                "node_count": len(self._nodes),
                "edge_count": len(self._edges),
                "nodes_by_kind": dict(sorted(by_kind.items())),
                "endpoint_visibility": dict(sorted(by_vis.items())),
            }

    async def save_sqlite(self, db_path: str, graph_id: str) -> None:
        conn = await aiosqlite.connect(db_path)
        try:
            await conn.execute("""
                CREATE TABLE IF NOT EXISTS app_graph_nodes (
                    graph_id TEXT NOT NULL,
                    node_id TEXT NOT NULL,
                    kind TEXT NOT NULL,
                    node_json TEXT NOT NULL,
                    PRIMARY KEY (graph_id, node_id)
                )
            """)
            await conn.execute("""
                CREATE TABLE IF NOT EXISTS app_graph_edges (
                    graph_id TEXT NOT NULL,
                    source_id TEXT NOT NULL,
                    relation TEXT NOT NULL,
                    target_id TEXT NOT NULL,
                    PRIMARY KEY (graph_id, source_id, relation, target_id)
                )
            """)
            for n in self.nodes():
                await conn.execute(
                    "INSERT OR REPLACE INTO app_graph_nodes VALUES (?, ?, ?, ?)",
                    (graph_id, n.node_id, n.kind.value, json.dumps(n.to_dict(), ensure_ascii=False)),
                )
            for e in self.edges():
                await conn.execute(
                    "INSERT OR IGNORE INTO app_graph_edges VALUES (?, ?, ?, ?)",
                    (graph_id, e.source_id, e.relation.value, e.target_id),
                )
            await conn.commit()
        finally:
            await conn.close()

    @classmethod
    async def load_sqlite(cls, db_path: str, graph_id: str) -> "ApplicationStateGraph":
        graph = cls()
        conn = await aiosqlite.connect(db_path)
        try:
            async with conn.execute("SELECT node_json FROM app_graph_nodes WHERE graph_id = ?", (graph_id,)) as cur:
                async for (raw,) in cur:
                    d = json.loads(raw)
                    node = AppGraphNode(
                        node_id=d["node_id"],
                        kind=AppNodeKind(d["kind"]),
                        label=d["label"],
                        origin=d.get("origin", ""),
                        path=d.get("path", ""),
                        method=d.get("method", ""),
                        visibility=AccessVisibility(d.get("visibility", AccessVisibility.PUBLIC.value)),
                        roles_seen=tuple(d.get("roles_seen") or ()),
                        identities_seen=tuple(d.get("identities_seen") or ()),
                        statuses_seen=tuple(d.get("statuses_seen") or ()),
                        response_kind=d.get("response_kind", ""),
                        scope_status=d.get("scope_status", AssetScopeStatus.UNVERIFIED.value),
                    )
                    graph._nodes[node.node_id] = node
            async with conn.execute("SELECT source_id, relation, target_id FROM app_graph_edges WHERE graph_id = ?", (graph_id,)) as cur:
                async for s, r, t in cur:
                    graph._edges.add((s, AppEdgeKind(r), t))
        finally:
            await conn.close()
        return graph


def _infer_visibility(roles: Set[str], identities: Set[str], statuses: Set[int]) -> AccessVisibility:
    non_anon_roles = {r for r in roles if r and r.lower() != "anonymous"}
    if "anonymous" in roles and non_anon_roles and (401 in statuses or 403 in statuses):
        return AccessVisibility.ROLE_SPECIFIC if len(non_anon_roles) == 1 else AccessVisibility.AUTHENTICATED
    if non_anon_roles and "anonymous" not in roles:
        return AccessVisibility.ROLE_SPECIFIC if len(non_anon_roles) == 1 else AccessVisibility.AUTHENTICATED
    if len(identities) == 1 and "anonymous" not in identities:
        return AccessVisibility.SESSION_SPECIFIC
    return AccessVisibility.PUBLIC


@dataclass(frozen=True)
class ExplorationTaskDraft:
    title: str
    capability: str
    url: str
    method: str
    parameter: str
    priority: int
    rationale: str


class DiscoveryIntelligenceAnalyzer:
    """Analyzes ApplicationStateGraph to propose prioritized MissionController tasks."""

    def analyze(
        self,
        graph: ApplicationStateGraph,
        *,
        covered_endpoints: Optional[Set[str]] = None,
    ) -> Dict[str, Any]:
        covered = covered_endpoints or set()
        orphan_routes: List[str] = []
        role_specific_apis: List[str] = []
        spa_shell_routes: List[str] = []
        parameterized_apis: List[str] = []
        drafts: List[ExplorationTaskDraft] = []

        incoming = {e.target_id for e in graph.edges() if e.relation in (AppEdgeKind.NAVIGATES_TO, AppEdgeKind.CALLS_API, AppEdgeKind.SUBMITS_TO, AppEdgeKind.REDIRECTS_TO)}
        for grp in graph.nodes(AppNodeKind.API_OPERATION_GROUP):
            if "{id}" in grp.path:
                parameterized_apis.append(grp.label)

        for node in graph.nodes():
            if node.kind not in (AppNodeKind.PAGE, AppNodeKind.API_ENDPOINT):
                continue
            if node.scope_status != AssetScopeStatus.AUTHORIZED.value:
                continue
            if node.response_kind == ResponseKind.SPA_SHELL.value:
                spa_shell_routes.append(node.label)
                continue
            if node.node_id not in incoming:
                orphan_routes.append(node.label)
            if node.visibility in (AccessVisibility.ROLE_SPECIFIC, AccessVisibility.AUTHENTICATED) and node.kind == AppNodeKind.API_ENDPOINT:
                role_specific_apis.append(node.label)
                drafts.append(ExplorationTaskDraft(
                    title=f"Review authz policy for {node.label}",
                    capability="authz.matrix",
                    url=f"{node.origin}{node.path}",
                    method=node.method,
                    parameter="",
                    priority=85,
                    rationale=f"Endpoint visibility classified as {node.visibility.value} from passive traffic",
                ))
            elif node.label not in covered and node.method == "GET":
                drafts.append(ExplorationTaskDraft(
                    title=f"Inspect headers at {node.label}",
                    capability="headers.assess",
                    url=f"{node.origin}{node.path}",
                    method="GET",
                    parameter="",
                    priority=55,
                    rationale="Observed authorized endpoint lacks header coverage",
                ))

        for pnode in graph.nodes(AppNodeKind.PARAMETER):
            pname = pnode.label.split(" ", 1)[0]
            if "(QUERY)" in pnode.label and pnode.method == "GET":
                full_url = f"{pnode.origin}{pnode.path}"
                drafts.append(ExplorationTaskDraft(
                    title=f"Screen SQLi on {pnode.path}?{pname}",
                    capability="sqli.assess",
                    url=full_url,
                    method="GET",
                    parameter=pname,
                    priority=75,
                    rationale="Query parameter observed in passive traffic",
                ))

        return {
            "orphan_routes": sorted(orphan_routes),
            "role_specific_apis": sorted(role_specific_apis),
            "spa_shell_routes": sorted(spa_shell_routes),
            "parameterized_apis": sorted(parameterized_apis),
            "task_drafts": drafts,
        }
