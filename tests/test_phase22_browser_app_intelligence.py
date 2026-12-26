"""Phase 22 tests: passive HAR/Playwright intelligence, redaction, ApplicationStateGraph & task drafts."""
from __future__ import annotations

import json

import pytest

from adapters.adapter2.app_intelligence import (
    AccessVisibility,
    AppNodeKind,
    ApplicationStateGraph,
    DiscoveryIntelligenceAnalyzer,
    GovernedTrafficRecorder,
    ResponseKind,
)
from adapters.adapter2.assets import AssetInventory
from adapters.adapter2.authorization_policy import ScopeAuthorizationPolicy


def _lab_scope() -> ScopeAuthorizationPolicy:
    return ScopeAuthorizationPolicy(
        allowed_hosts={"127.0.0.1"},
        allowed_schemes={"http"},
        allowed_ports={13000, 18080, 18888},
        allowed_path_prefixes=("/",),
        allowed_methods={"GET", "POST"},
        max_requests_budget=100,
    )


@pytest.mark.asyncio
async def test_har_and_playwright_redaction_graph_and_sqlite_roundtrip(tmp_path):
    scope = _lab_scope()
    recorder = GovernedTrafficRecorder(scope_engine=scope)
    graph = ApplicationStateGraph()
    inv = AssetInventory(scope, scan_date="2026-12-26T18:00:00Z", allow_private_ips=True)

    secret_jwt = "eyJhbGciOiJIUzI1NiJ9.SYNTHETIC_LAB_SECRET_JWT_PAYLOAD.sig"
    secret_cookie = "JSESSIONID=SYNTHETIC_WEBGOAT_COOKIE_999"
    secret_pwd = "SyntheticLabPassword42!"

    har = {
        "log": {
            "entries": [
                {
                    "time": 12.5,
                    "request": {
                        "method": "GET",
                        "url": "http://127.0.0.1:13000/rest/products/search?q=apple&api_key=TOPSECRETKEY123",
                        "headers": [{"name": "Authorization", "value": f"Bearer {secret_jwt}"}],
                    },
                    "response": {
                        "status": 200,
                        "headers": [{"name": "Content-Type", "value": "application/json"}],
                        "content": {"text": '{"status":"success","data":[]}'},
                    },
                    "_initiator": {"url": "http://127.0.0.1:13000/"},
                },
                {
                    "time": 8.0,
                    "request": {
                        "method": "GET",
                        "url": "http://127.0.0.1:13000/.env.example",
                        "headers": [],
                    },
                    "response": {
                        "status": 200,
                        "headers": [{"name": "Content-Type", "value": "text/html"}],
                        "content": {"text": "<!DOCTYPE html><html><body><app-root></app-root></body></html>"},
                    },
                },
                {
                    "time": 15.0,
                    "request": {
                        "method": "GET",
                        "url": "http://127.0.0.1:18888/workshop/api/mechanic/mechanic_report?report_id=4",
                        "headers": [{"name": "Authorization", "value": f"Bearer {secret_jwt}"}],
                    },
                    "response": {
                        "status": 200,
                        "headers": [{"name": "Content-Type", "value": "application/json"}],
                        "content": {"text": '{"id":4}'},
                    },
                },
                {
                    "time": 9.0,
                    "request": {
                        "method": "GET",
                        "url": "http://127.0.0.1:18888/api/v2/orders/1042",
                        "headers": [{"name": "Authorization", "value": f"Bearer {secret_jwt}"}],
                    },
                    "response": {
                        "status": 200,
                        "headers": [{"name": "Content-Type", "value": "application/json"}],
                        "content": {"text": '{"id":1042}'},
                    },
                },
                # Out-of-scope entry must be classified OUT_OF_SCOPE and never synced to inventory.
                {
                    "time": 2.0,
                    "request": {
                        "method": "GET",
                        "url": "https://external.example/track?id=1",
                        "headers": [],
                    },
                    "response": {"status": 200, "headers": [], "content": {"text": ""}},
                },
            ]
        }
    }
    obs_user = recorder.ingest_har(har, identity_id="crapi-a", role="member")
    # Duplicate ingest must deduplicate.
    assert graph.ingest_observations(obs_user, inventory=inv) == len(obs_user)
    assert graph.ingest_observations(obs_user, inventory=inv) == 0

    # Anonymous 401 on mechanic_report + WebGoat login redirect event.
    pw_events = [
        {
            "method": "GET",
            "url": "http://127.0.0.1:18888/workshop/api/mechanic/mechanic_report?report_id=4",
            "status": 401,
            "response_headers": {"Content-Type": "application/json"},
        },
        {
            "method": "POST",
            "url": "http://127.0.0.1:18080/WebGoat/login",
            "status": 302,
            "request_headers": {"Cookie": secret_cookie, "Content-Type": "application/x-www-form-urlencoded"},
            "response_headers": {"Location": "/WebGoat/start.mvc", "Set-Cookie": secret_cookie},
            "post_data": {"text": f"username=webgoat_a&password={secret_pwd}"},
        },
    ]
    obs_anon = recorder.ingest_playwright_events(pw_events, identity_id="anonymous", role="anonymous")
    graph.ingest_observations(obs_anon, inventory=inv)

    # Zero raw secrets anywhere in serialized observations or graph nodes.
    blob = json.dumps([o.to_dict() for o in obs_user + obs_anon] + [n.to_dict() for n in graph.nodes()])
    for secret in (secret_jwt, secret_cookie, secret_pwd, "TOPSECRETKEY123"):
        assert secret not in blob, f"Raw secret leaked: {secret[:12]}"

    # Response classification & API path template normalization.
    by_label = {n.label: n for n in graph.nodes()}
    assert by_label["GET /.env.example"].response_kind == ResponseKind.SPA_SHELL.value
    assert by_label["GET /workshop/api/mechanic/mechanic_report"].visibility == AccessVisibility.ROLE_SPECIFIC
    assert "GET /api/v2/orders/{id}" in by_label

    # SQLite persistence round-trip.
    db_path = str(tmp_path / "app_graph.sqlite")
    await graph.save_sqlite(db_path, "g1")
    loaded = await ApplicationStateGraph.load_sqlite(db_path, "g1")
    assert loaded.summary()["node_count"] == graph.summary()["node_count"]
    assert loaded.summary()["edge_count"] == graph.summary()["edge_count"]

    # Out-of-scope external URL never entered authorized AssetInventory.
    assert not any("external.example" in a.display_name for a in inv.authorized_assets())

    # Discovery intelligence produces structured drafts without claiming findings.
    analysis = DiscoveryIntelligenceAnalyzer().analyze(loaded)
    assert "GET /api/v2/orders/{id}" in analysis["parameterized_apis"]
    assert "GET /.env.example" in analysis["spa_shell_routes"]
    assert "GET /workshop/api/mechanic/mechanic_report" in analysis["role_specific_apis"]
    assert any(d.capability == "authz.matrix" for d in analysis["task_drafts"])
    assert any(d.capability == "sqli.assess" and d.parameter == "q" for d in analysis["task_drafts"])
