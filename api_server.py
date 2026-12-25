"""Local JSON API for AI Look.  No frontend/dashboard is served here.

The same backend can later be consumed by a web UI, Tauri desktop shell, or a
mobile companion.  Binding beyond loopback requires an API token.
"""
from __future__ import annotations

import hmac
import ipaddress
import json
import os
import sqlite3
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional
from urllib.parse import unquote, urlsplit

from knowledge import KnowledgeService, LookupValidationError
from llm_report import OpenAICompatibleLLM, generate_report
from ml_rag_pipeline import run_ml_rag_pipeline
from ml_triage import MLTriage
from rag import RagIndex, seed_documents

MAX_BODY_BYTES = 1024 * 1024


def is_loopback_host(host: str) -> bool:
    if host in {"localhost", "127.0.0.1", "::1"}:
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def read_findings_sqlite(path: str | Path, *, limit: int = 200) -> List[Dict[str, Any]]:
    db_path = Path(path)
    if not db_path.is_file():
        return []
    limit = max(1, min(1000, int(limit)))
    conn = sqlite3.connect(f"{db_path.resolve().as_uri()}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    try:
        tables = {
            row[0]
            for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            ).fetchall()
        }
        if not {"findings", "scan_findings"}.issubset(tables):
            return []
        rows = conn.execute(
            """
            SELECT f.id, f.fingerprint, f.type, f.target, f.parameter, f.method,
                   f.current_status AS status, sf.severity, sf.confidence,
                   sf.cvss_score, sf.priority_score, sf.cwe_id, sf.source,
                   sf.remediation, sf.evidence, sf.recorded_at,
                   sf.ml_class, sf.ml_confidence
            FROM findings f
            JOIN scan_findings sf ON sf.finding_id = f.id
            ORDER BY sf.recorded_at DESC, sf.priority_score DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()
        findings = []
        for row in rows:
            item = dict(row)
            try:
                item["evidence"] = json.loads(item.get("evidence") or "[]")
            except ValueError:
                item["evidence"] = []
            findings.append(item)
        return findings
    finally:
        conn.close()


class ApiApplication:
    def __init__(
        self,
        *,
        knowledge: Optional[KnowledgeService] = None,
        rag_index: Optional[RagIndex] = None,
        rag_index_path: Optional[str] = None,
        llm: Optional[OpenAICompatibleLLM] = None,
        findings_provider: Optional[Callable[[int], List[Dict[str, Any]]]] = None,
        database_path: str = "data/lifecycle.db",
        api_token: Optional[str] = None,
        ml_triage: Optional[MLTriage] = None,
        ml_model_path: Optional[str] = None,
        knowledge_updater: Any = None,
    ):
        self.knowledge = knowledge or KnowledgeService()
        self._rag_index = rag_index
        self.rag_index_path = rag_index_path
        self.llm = llm or OpenAICompatibleLLM(enabled=False)
        self.findings_provider = findings_provider or (
            lambda limit: read_findings_sqlite(database_path, limit=limit)
        )
        self.api_token = (
            api_token
            if api_token is not None
            else os.environ.get("AI_LOOK_API_TOKEN", "").strip() or None
        )
        self.ml_triage = ml_triage
        self.ml_model_path = ml_model_path
        self.knowledge_updater = knowledge_updater

    @property
    def rag_index(self) -> RagIndex:
        if self._rag_index is None:
            if self.rag_index_path and Path(self.rag_index_path).is_file():
                self._rag_index = RagIndex.load(self.rag_index_path)
            else:
                self._rag_index = RagIndex.build(seed_documents())
        return self._rag_index

    def authorized(self, headers: Dict[str, str]) -> bool:
        if not self.api_token:
            return True
        supplied = headers.get("x-api-key", "")
        auth = headers.get("authorization", "")
        if auth.lower().startswith("bearer "):
            supplied = auth[7:].strip()
        return bool(supplied) and hmac.compare_digest(supplied, self.api_token)

    def handle(
        self,
        method: str,
        raw_path: str,
        *,
        headers: Optional[Dict[str, str]] = None,
        body: bytes = b"",
    ) -> tuple[int, Dict[str, Any]]:
        headers = {k.lower(): v for k, v in (headers or {}).items()}
        path = urlsplit(raw_path).path.rstrip("/") or "/"
        if len(body) > MAX_BODY_BYTES:
            return 413, {"error": "request_body_too_large", "max_bytes": MAX_BODY_BYTES}
        if path == "/health" and method == "GET":
            return 200, {
                "status": "ok",
                "service": "ai-look-api",
                "frontend": False,
                "llm_enabled": bool(self.llm.enabled),
            }
        if not self.authorized(headers):
            return 401, {"error": "unauthorized"}
        try:
            payload = self._json_body(body) if method in {"POST", "PUT", "PATCH"} else {}
            if method == "GET" and path == "/v1/findings":
                return 200, {"findings": self.findings_provider(200)}
            if method == "GET" and path.startswith("/v1/lookup/cve/"):
                return 200, self.knowledge.lookup_cve(unquote(path.rsplit("/", 1)[1]))
            if method == "GET" and path.startswith("/v1/lookup/cwe/"):
                return 200, self.knowledge.lookup_cwe(unquote(path.rsplit("/", 1)[1]))
            if method == "GET" and path.startswith("/v1/lookup/kev/"):
                return 200, self.knowledge.lookup_kev(unquote(path.rsplit("/", 1)[1]))
            if method == "GET" and path.startswith("/v1/lookup/epss/"):
                return 200, self.knowledge.lookup_epss(unquote(path.rsplit("/", 1)[1]))
            if method == "GET" and path.startswith("/v1/lookup/osv/"):
                return 200, self.knowledge.lookup_osv(unquote(path.rsplit("/", 1)[1]))
            if method == "POST" and path == "/v1/enrich":
                return 200, self.knowledge.enrich(
                    cve_ids=self._string_list(payload, "cve_ids"),
                    cwe_ids=self._string_list(payload, "cwe_ids"),
                    osv_ids=self._string_list(payload, "osv_ids"),
                    force_refresh=bool(payload.get("force_refresh", False)),
                )
            if method == "POST" and path == "/v1/rag/search":
                query = str(payload.get("query") or "")
                return 200, self.rag_index.search(
                    query,
                    top_k=int(payload.get("top_k") or 5),
                    method=str(payload.get("method") or "hybrid_rerank"),
                )
            if method == "GET" and path == "/v1/knowledge/status":
                if self.knowledge_updater is None:
                    return 200, {"configured": False}
                return 200, {"configured": True, **self.knowledge_updater.status()}
            if method == "POST" and path == "/v1/pipeline/report":
                findings = payload.get("findings")
                if not isinstance(findings, list) or len(findings) > 100:
                    return 400, {"error": "findings_must_be_list_of_at_most_100"}
                use_ml = bool(payload.get("use_ml", False))
                triage = self.ml_triage
                if use_ml and triage is None and self.ml_model_path:
                    triage = MLTriage.try_from_path(self.ml_model_path)
                llm = self.llm if payload.get("use_llm") else OpenAICompatibleLLM(enabled=False)
                return 200, run_ml_rag_pipeline(
                    findings,
                    coverage=payload.get("coverage") or [],
                    rag_index=self.rag_index,
                    knowledge=self.knowledge,
                    llm=llm,
                    ml_triage=triage,
                    use_ml=use_ml,
                    use_rag=bool(payload.get("use_rag", True)),
                    enrich=bool(payload.get("enrich", True)),
                    language=str(payload.get("language") or "en"),
                    audience=str(payload.get("audience") or "technical"),
                    top_k=max(1, min(50, int(payload.get("top_k") or 5))),
                )
            if method == "POST" and path == "/v1/report":
                findings = payload.get("findings")
                if not isinstance(findings, list):
                    return 400, {"error": "findings_must_be_list"}
                rag_results = payload.get("rag_results")
                if rag_results is None and payload.get("rag_query"):
                    rag_results = self.rag_index.search(
                        str(payload["rag_query"]), top_k=5, method="hybrid"
                    )["results"]
                enrichment = payload.get("enrichment")
                if enrichment is None and payload.get("enrich"):
                    cwe_ids = sorted({
                        str(f.get("cwe_id")) for f in findings
                        if isinstance(f, dict) and f.get("cwe_id")
                    })
                    cve_ids = sorted({
                        str(f.get("cve_id")) for f in findings
                        if isinstance(f, dict) and f.get("cve_id")
                    })
                    enrichment = self.knowledge.enrich(
                        cve_ids=cve_ids, cwe_ids=cwe_ids
                    )
                llm = self.llm if payload.get("use_llm") else OpenAICompatibleLLM(enabled=False)
                return 200, generate_report(
                    findings=findings,
                    coverage=payload.get("coverage") or [],
                    enrichment=enrichment or {},
                    rag_results=rag_results or [],
                    language=str(payload.get("language") or "en"),
                    audience=str(payload.get("audience") or "technical"),
                    llm=llm,
                )
            return 404, {"error": "not_found", "path": path}
        except LookupValidationError as exc:
            return 400, {"error": "validation_error", "detail": str(exc)}
        except ValueError as exc:
            return 400, {"error": "validation_error", "detail": str(exc)}
        except Exception as exc:  # API boundary: do not leak stack traces
            return 500, {"error": "internal_error", "detail": type(exc).__name__}

    @staticmethod
    def _json_body(body: bytes) -> Dict[str, Any]:
        if not body:
            return {}
        try:
            payload = json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as exc:
            raise ValueError(f"Invalid JSON body: {exc}") from exc
        if not isinstance(payload, dict):
            raise ValueError("JSON body must be an object")
        return payload

    @staticmethod
    def _string_list(payload: Dict[str, Any], key: str) -> List[str]:
        value = payload.get(key) or []
        if not isinstance(value, list) or len(value) > 20:
            raise ValueError(f"{key} must be a list of at most 20 strings")
        if not all(isinstance(item, str) and len(item) <= 200 for item in value):
            raise ValueError(f"{key} must contain short strings only")
        return value


def make_handler(app: ApiApplication):
    class Handler(BaseHTTPRequestHandler):
        server_version = "AILookAPI/0.5"

        def _dispatch(self, method: str) -> None:
            length = int(self.headers.get("Content-Length") or 0)
            if length > MAX_BODY_BYTES:
                self._send(413, {"error": "request_body_too_large"})
                return
            body = self.rfile.read(length) if length else b""
            status, payload = app.handle(
                method,
                self.path,
                headers=dict(self.headers.items()),
                body=body,
            )
            self._send(status, payload)

        def _send(self, status: int, payload: Dict[str, Any]) -> None:
            encoded = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(encoded)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(encoded)

        def do_GET(self):  # noqa: N802 - stdlib handler API
            self._dispatch("GET")

        def do_POST(self):  # noqa: N802
            self._dispatch("POST")

        def log_message(self, format: str, *args: Any) -> None:
            return

    return Handler


def serve(
    app: ApiApplication,
    *,
    host: str = "127.0.0.1",
    port: int = 8765,
) -> None:
    if not is_loopback_host(host) and not app.api_token:
        raise ValueError(
            "Refusing to bind API beyond loopback without AI_LOOK_API_TOKEN"
        )
    server = ThreadingHTTPServer((host, int(port)), make_handler(app))
    print(f"AI Look API listening on http://{host}:{port} (JSON only, no frontend)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
