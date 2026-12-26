"""Phase 23 tests: declarative multi-identity authorization intelligence, SPA rejection & retest."""
from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from adapters.adapter2.auth_session import IdentityProfile, SessionVault
from adapters.adapter2.authorization_policy import ScopeAuthorizationPolicy
from adapters.adapter2.authz_intelligence import (
    AuthzClassification,
    AuthzEvidenceExtractionRule,
    AuthzIntelligenceVerifier,
    AuthzPolicyKind,
    DeclarativeAuthzSpec,
    IdentityCatalog,
    IdentityRoleKind,
)
from adapters.adapter2.budget import BudgetManager
from adapters.adapter2.context import create_context
from adapters.adapter2.orchestrator import AssessmentOrchestrator
from adapters.adapter2.pipeline_runner import build_default_tool_registry
from adapters.adapter2.request import RequestConfig, RequestEngine
from adapters.adapter2.retest import RetestDisposition, RetestEngine, build_default_retest_runners
from adapters.adapter2.tool_registry import ToolExecutionContext
from adapters.adapter2.verification import VerificationOutcome
from core_engine import FindingsPipeline, ObservationStatus
from reporting.reporter import Reporter


def _start_authz_fixture():
    state = {"fixed": False}
    tokens = {"tok_a": "user_a", "tok_b": "user_b", "tok_ro": "readonly", "tok_admin": "admin"}

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_a):
            return

        def _send(self, code: int, body: str, ctype: str = "application/json"):
            raw = body.encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _actor(self):
            auth = self.headers.get("Authorization") or ""
            if auth.startswith("Bearer "):
                return tokens.get(auth.split(" ", 1)[1].strip())
            return None

        def do_GET(self):
            path = self.path.split("?", 1)[0]
            actor = self._actor()
            if path == "/api/reports/101":
                if actor is None:
                    return self._send(401, json.dumps({"error": "unauthorized"}))
                if state["fixed"] and actor != "user_a":
                    return self._send(403, json.dumps({"error": "forbidden"}))
                return self._send(200, json.dumps({"id": 101, "vehicle": {"owner": "user_a"}, "details": "OWNER_A_PRIVATE_MARKER"}))
            if path == "/api/reports/999":
                return self._send(404, json.dumps({"error": "not found"}))
            if path == "/api/posts/1":
                return self._send(200, json.dumps({"id": 1, "owner": "user_a", "text": "public community post"}))
            if path == "/api/admin/audit":
                if actor is None:
                    return self._send(401, json.dumps({"error": "unauthorized"}))
                if state["fixed"] and actor != "admin":
                    return self._send(403, json.dumps({"error": "forbidden"}))
                return self._send(200, json.dumps({"id": 7, "owner": "admin", "secret_flag": "ADMIN_AUDIT_MARKER"}))
            if path == "/api/spa-fallback":
                return self._send(200, "<!DOCTYPE html><html><body><app-root></app-root></body></html>", "text/html")
            return self._send(404, json.dumps({"error": "not found"}))

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, t, state, f"http://127.0.0.1:{srv.server_address[1]}"


@pytest.mark.asyncio
async def test_multi_identity_authz_matrix_spa_guard_and_retest(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    srv, thread, state, base = _start_authz_fixture()
    try:
        port = srv.server_address[1]
        policy = ScopeAuthorizationPolicy(
            allowed_hosts={"127.0.0.1"}, allowed_schemes={"http"}, allowed_ports={port},
            allowed_path_prefixes=("/",), allowed_methods={"GET", "POST"},
            approved_identities=("user_a", "user_b", "readonly", "admin"), max_requests_budget=200,
        )

        async def resolver(name, _p):
            return [name]

        engine = RequestEngine(policy, config=RequestConfig(allow_private_ips=True), resolver=resolver)
        vault = SessionVault(policy, approved_identities=("user_a", "user_b", "readonly", "admin"))
        await vault.register_session(IdentityProfile("user_a", "member"), {"authorization": "Bearer tok_a"}, allowed_origins=[base])
        await vault.register_session(IdentityProfile("user_b", "member"), {"authorization": "Bearer tok_b"}, allowed_origins=[base])
        await vault.register_session(IdentityProfile("readonly", "readonly"), {"authorization": "Bearer tok_ro"}, allowed_origins=[base])
        await vault.register_session(IdentityProfile("admin", "admin", is_privileged=True), {"authorization": "Bearer tok_admin"}, allowed_origins=[base])

        cat = IdentityCatalog()
        cat.register("user_a", IdentityRoleKind.USER_A, "member")
        cat.register("user_b", IdentityRoleKind.USER_B, "member")
        cat.register("readonly", IdentityRoleKind.READ_ONLY, "readonly")
        cat.register("admin", IdentityRoleKind.ADMINISTRATOR, "admin", is_privileged=True)
        assert len(cat.all_entries()) == 5

        budget = BudgetManager(default_max_requests=200)
        db_path = str(tmp_path / "p23.sqlite")
        pipeline = FindingsPipeline(db_name=db_path, enable_ai=False)

        bola_spec = DeclarativeAuthzSpec(
            spec_id="report-101", endpoint_url=f"{base}/api/reports/101", resource_id="101",
            owner_identity="user_a", comparison_identities=("user_b", "anonymous"),
            policy_kind=AuthzPolicyKind.OWNER_ONLY,
            evidence_rules=AuthzEvidenceExtractionRule(
                synthetic_markers=("OWNER_A_PRIVATE_MARKER",),
                json_id_field="id", json_owner_path="vehicle.owner",
                nonexistent_control_url=f"{base}/api/reports/999",
            ),
        )
        public_spec = DeclarativeAuthzSpec(
            spec_id="post-1", endpoint_url=f"{base}/api/posts/1", resource_id="1",
            owner_identity="user_a", comparison_identities=("user_b", "anonymous"),
            policy_kind=AuthzPolicyKind.PUBLIC_READ_AUTH_WRITE,
            evidence_rules=AuthzEvidenceExtractionRule(json_id_field="id", json_owner_path="owner"),
        )
        bfla_spec = DeclarativeAuthzSpec(
            spec_id="admin-audit", endpoint_url=f"{base}/api/admin/audit", resource_id="7",
            owner_identity="admin", comparison_identities=("readonly", "anonymous"),
            required_roles=("admin",), policy_kind=AuthzPolicyKind.ROLE_RESTRICTED,
            evidence_rules=AuthzEvidenceExtractionRule(synthetic_markers=("ADMIN_AUDIT_MARKER",), json_id_field="id"),
        )
        incomplete_spec = DeclarativeAuthzSpec(
            spec_id="incomplete", endpoint_url=f"{base}/api/reports/101",
            policy_kind=AuthzPolicyKind.UNKNOWN_POLICY,
        )
        spa_spec = DeclarativeAuthzSpec(
            spec_id="spa", endpoint_url=f"{base}/api/spa-fallback",
            policy_kind=AuthzPolicyKind.OWNER_ONLY,
            evidence_rules=AuthzEvidenceExtractionRule(synthetic_markers=("SOME_MARKER",)),
        )

        # Direct verifier checks on incomplete & SPA specs.
        verifier = AuthzIntelligenceVerifier(engine, policy, vault, budget_manager=budget, scan_id="p23-direct")
        inc_comps, inc_reps = await verifier.verify_spec(incomplete_spec)
        assert inc_comps[0].classification == AuthzClassification.MISSING_PREREQUISITES
        assert inc_reps[0].outcome == VerificationOutcome.INCONCLUSIVE
        spa_comps, spa_reps = await verifier.verify_spec(spa_spec)
        assert spa_comps[0].classification == AuthzClassification.INCONCLUSIVE_ACCESS
        assert spa_reps[0].outcome == VerificationOutcome.INCONCLUSIVE

        # ToolRegistry integration via authz.matrix.
        ctx = create_context(
            project_id="p23-proj", scan_id="p23-scan", scan_date="2026-12-26T18:00:00Z",
            target_url=base, scope=policy, request_engine=engine, budget_manager=budget,
        )
        orch = AssessmentOrchestrator(ctx, pipeline, Reporter())
        reg = build_default_tool_registry(orch, session_vault=vault, authz_specs=[bola_spec, public_spec, bfla_spec])
        tctx = ToolExecutionContext(scan_id="p23-scan", worker_role="AUTH_AUTHZ_WORKER", scope_engine=policy, budget_manager=budget)
        assert (await reg.invoke("authz.matrix", {"url": bola_spec.endpoint_url}, tctx)).status == "OK"
        assert (await reg.invoke("authz.matrix", {"url": public_spec.endpoint_url}, tctx)).status == "OK"
        assert (await reg.invoke("authz.matrix", {"url": bfla_spec.endpoint_url}, tctx)).status == "OK"

        res = await orch.finalize()
        present = {f.type for f in res.findings if f.observation_status == ObservationStatus.PRESENT}
        assert "BROKEN_OBJECT_LEVEL_AUTHORIZATION" in present
        assert "BROKEN_FUNCTION_LEVEL_AUTHORIZATION" in present
        # Public post must NOT produce a false positive finding.
        assert not any("/api/posts/1" in f.target for f in res.findings if f.observation_status == ObservationStatus.PRESENT)

        # Remediate endpoints and verify RetestEngine transitions OPEN -> FIXED.
        state["fixed"] = True
        runners = build_default_retest_runners(
            engine, policy, budget_manager=budget, scan_id="p23-retest",
            session_vault=vault, authz_specs=[bola_spec, bfla_spec],
        )
        retest = await RetestEngine(pipeline).retest_project(
            project_id="p23-proj", scan_id="p23-retest", scan_date="2026-12-27T00:00:00Z", runners=runners,
        )
        assert retest.fixed_count == 2
        assert retest.present_count == 0
        assert all(r.disposition == RetestDisposition.FIXED_VERIFIED for r in retest.records)

        await pipeline.close()
        await engine.aclose()
    finally:
        srv.shutdown()
        srv.server_close()
        thread.join(timeout=2)
