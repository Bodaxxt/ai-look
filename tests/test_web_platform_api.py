"""Security, contract, and integration tests for the local AI Look Web Platform API."""
from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import httpx
import pytest

from api.app import create_app

CSRF = {"X-AILook-Client": "web-console"}


class _DemoHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        body = b"<html><body><h1>AI Look Local Fixture</h1></body></html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format, *args):
        return


@pytest.fixture()
def loopback_server():
    srv = HTTPServer(("127.0.0.1", 0), _DemoHandler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        yield f"http://127.0.0.1:{port}", port
    finally:
        srv.shutdown()
        srv.server_close()


@pytest.mark.asyncio
async def test_api_security_headers_and_csrf_guards(tmp_path: Path):
    app = create_app(db_path=str(tmp_path / "sec.db"), serve_frontend=False, allow_test_host=True)
    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8420") as client:
            # GET health returns strict security headers and no-store cache control.
            r = await client.get("/api/v1/health")
            assert r.status_code == 200
            assert "default-src 'self'" in r.headers["content-security-policy"]
            assert r.headers["x-content-type-options"] == "nosniff"
            assert r.headers["x-frame-options"] == "DENY"
            assert r.headers["referrer-policy"] == "no-referrer"
            assert r.headers["cache-control"] == "no-store"
            body = r.json()
            assert body["protected_invariants"]["ai_decision_authority"] is False

            # State-changing call missing X-AILook-Client is rejected (403).
            r2 = await client.post("/api/v1/benchmarks/run-reference", json={"trials": 1})
            assert r2.status_code == 403
            assert r2.json()["error"]["code"] == "CSRF_HEADER_REQUIRED"

            # Cross-origin state-changing call is rejected (403).
            r3 = await client.post(
                "/api/v1/benchmarks/run-reference",
                json={"trials": 1},
                headers={**CSRF, "Origin": "https://evil.example"},
            )
            assert r3.status_code == 403
            assert r3.json()["error"]["code"] == "ORIGIN_REJECTED"

            # Non-loopback Host header is rejected (403).
            r4 = await client.get("/api/v1/health", headers={"Host": "evil.example"})
            assert r4.status_code == 403
            assert r4.json()["error"]["code"] == "HOST_REJECTED"


@pytest.mark.asyncio
async def test_api_mission_scope_har_authz_ai_benchmark_and_exports(tmp_path: Path, loopback_server):
    target_url, port = loopback_server
    scope_file = tmp_path / "scope.json"
    scope_file.write_text(
        json.dumps(
            {
                "allowed_hosts": ["127.0.0.1"],
                "allowed_schemes": ["http"],
                "allowed_ports": [port],
                "allowed_path_prefixes": ["/"],
                "allowed_methods": ["GET", "POST"],
                "max_requests_budget": 20,
                "max_concurrency": 2,
                "authorization_reference": "LOCAL-TEST",
            }
        ),
        encoding="utf-8",
    )

    app = create_app(
        db_path=str(tmp_path / "platform.db"),
        workspace_root=tmp_path,
        serve_frontend=False,
        allow_test_host=True,
    )
    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8420") as client:
            # 1. Scope denial on external target.
            deny = await client.post(
                "/api/v1/scopes/validate",
                headers=CSRF,
                json={"target_url": "https://example.org/", "method": "GET", "scope": {"scope_file": "scope.json"}},
            )
            assert deny.status_code == 200
            assert deny.json()["authorized"] is False

            # 2. Mission creation on authorized target & approval workflow.
            mc = await client.post(
                "/api/v1/missions",
                headers=CSRF,
                json={
                    "mission_id": "m-api-test",
                    "project_id": "proj-api",
                    "target_url": f"{target_url}/",
                    "objective": "Verify API mission persistence",
                    "scope": {"scope_file": "scope.json", "allow_private_ips": True},
                    "capabilities": ["surface.discover", "headers.assess"],
                    "max_request_budget": 15,
                    "auto_run": False,
                },
            )
            assert mc.status_code == 200
            mdata = mc.json()
            assert mdata["mission_overview"]["mission_id"] == "m-api-test"
            assert mdata["mission_overview"]["status"] == "READY"
            assert len(mdata["task_dag"]) == 2
            assert mdata["coverage_honesty"]["partial_coverage_warning"] is True

            # Out-of-scope mission creation rejected (403).
            bad_m = await client.post(
                "/api/v1/missions",
                headers=CSRF,
                json={
                    "project_id": "proj-api",
                    "target_url": "https://unauthorized.example/",
                    "objective": "Should deny",
                    "scope": {"scope_file": "scope.json"},
                },
            )
            assert bad_m.status_code == 403

            # Reject illegal mission transition (READY -> COMPLETED not directly valid from API enum).
            bad_tr = await client.post(
                "/api/v1/missions/m-api-test/transition",
                headers=CSRF,
                json={"target_status": "INTERRUPTED", "reason": "invalid from ready"},
            )
            assert bad_tr.status_code == 409

            # 3. Passive HAR ingestion redacts secrets before persistence.
            secret_tok = "TOP_SECRET_BEARER_VALUE_123456"
            har_res = await client.post(
                "/api/v1/app-intelligence/ingest-har",
                headers=CSRF,
                json={
                    "graph_id": "g-test",
                    "identity_id": "user_a",
                    "role": "member",
                    "har_data": {
                        "log": {
                            "entries": [
                                {
                                    "request": {
                                        "method": "GET",
                                        "url": f"{target_url}/api/orders/42?token=QUERY_SECRET_XYZ",
                                        "headers": [{"name": "Authorization", "value": f"Bearer {secret_tok}"}],
                                    },
                                    "response": {
                                        "status": 200,
                                        "headers": [{"name": "Content-Type", "value": "application/json"}],
                                        "content": {"text": '{"id":42}'},
                                    },
                                }
                            ]
                        }
                    },
                    "scope": {"scope_file": "scope.json", "allow_private_ips": True},
                },
            )
            assert har_res.status_code == 200
            raw_har_json = har_res.text
            assert secret_tok not in raw_har_json
            assert "QUERY_SECRET_XYZ" not in raw_har_json
            assert har_res.json()["redaction_guaranteed"] is True
            assert len(har_res.json()["analysis"]["parameterized_apis"]) == 1

            # 4. DeclarativeAuthzSpec validation rejects extra fields and fails closed on UNKNOWN_POLICY.
            bad_spec = await client.post(
                "/api/v1/authz/specs/validate",
                headers=CSRF,
                json={"spec": {"spec_id": "s1", "endpoint_url": target_url, "undeclared_field": True}},
            )
            assert bad_spec.status_code == 200
            assert bad_spec.json()["valid"] is False

            inc_spec = await client.post(
                "/api/v1/authz/specs/validate",
                headers=CSRF,
                json={"spec": {"spec_id": "s1", "endpoint_url": target_url, "policy_kind": "UNKNOWN_POLICY"}},
            )
            assert inc_spec.status_code == 200
            assert inc_spec.json()["valid"] is True
            assert inc_spec.json()["has_complete_contract"] is False
            assert inc_spec.json()["predicted_outcome_behavior"] == "INCONCLUSIVE_MISSING_PREREQUISITES"

            # 5. AI Provider registration never echoes secret and enforces test gate before enabling.
            api_secret = "sk-never-echo-this-key-9999"
            reg = await client.post(
                "/api/v1/ai/providers",
                headers=CSRF,
                json={
                    "model_id": "test-openai",
                    "preset_id": "openai",
                    "model_identifier": "gpt-test",
                    "api_key": api_secret,
                },
            )
            assert reg.status_code == 200
            assert api_secret not in reg.text
            assert reg.json()["has_secret"] is True

            ai_ov = await client.get("/api/v1/ai/overview")
            assert ai_ov.status_code == 200
            assert api_secret not in ai_ov.text
            assert ai_ov.json()["authoritative_security_decision"] is False
            assert any(s["state"] == "ACCESS_RESTRICTED_UNAVAILABLE" for s in ai_ov.json()["readiness_slots"])

            tog = await client.post(
                "/api/v1/ai/providers/test-openai/toggle",
                headers=CSRF,
                json={"enabled": True},
            )
            assert tog.status_code == 400
            assert tog.json()["error"]["code"] == "PROVIDER_NOT_TESTED"

            # 6. Benchmark reference harness explicitly labels source and Mode E UNAVAILABLE.
            b_res = await client.post("/api/v1/benchmarks/run-reference", headers=CSRF, json={"trials": 2})
            assert b_res.status_code == 200
            b_json = b_res.json()
            assert b_json["execution_source"] == "SCRIPTED_REFERENCE_HARNESS"
            assert b_json["live_ai_provider_used"] is False
            assert b_json["mode_results"]["MODE_E_EXTERNAL_PLATFORM"]["status"] == "UNAVAILABLE"
            assert b_json["mode_results"]["MODE_E_EXTERNAL_PLATFORM"]["metrics"] is None

            # 7. Report exports (JSON/CSV/SARIF).
            for fmt in ("json", "csv", "sarif"):
                exp = await client.get(f"/api/v1/reports/export/proj-api?format={fmt}")
                assert exp.status_code == 200
                assert "attachment;" in exp.headers["content-disposition"]
