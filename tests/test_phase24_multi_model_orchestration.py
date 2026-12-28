"""Phase 24 tests: multi-model specialist orchestration, independent critic & frontier readiness."""
from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from adapters.adapter2.approvals import ApprovalLevel
from adapters.adapter2.authorization_policy import ScopeAuthorizationPolicy
from adapters.adapter2.tool_registry import ToolInputBase, ToolRegistry, ToolRiskLevel, ToolSpec
from adapters.shared.ai.manager import ModelProviderManager
from adapters.shared.ai.models import AIBudgetConfig, ProviderCategory, ProviderProtocol
from adapters.shared.ai.orchestration import (
    FrontierModelReadinessRegistry,
    FrontierReadinessState,
    MultiAgentOrchestrator,
    SpecialistAgentRole,
)
from adapters.shared.ai.router import ModelRouter
from adapters.shared.ai.accounting import AIBudgetTracker


def _start_mock_provider(protocol: str, responder):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_a):
            return

        def do_POST(self):
            ln = int(self.headers.get("Content-Length") or "0")
            body = json.loads(self.rfile.read(ln).decode("utf-8") or "{}")
            text = responder(body)
            if protocol == "openai":
                out = {"choices": [{"message": {"content": text}}], "usage": {"prompt_tokens": 20, "completion_tokens": 15}}
            elif protocol == "anthropic":
                out = {"content": [{"type": "text", "text": text}], "usage": {"input_tokens": 25, "output_tokens": 18}}
            else:
                out = {"candidates": [{"content": {"parts": [{"text": text}]}}], "usageMetadata": {"promptTokenCount": 18, "candidatesTokenCount": 12}}
            raw = json.dumps(out).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, t, f"http://127.0.0.1:{srv.server_address[1]}"


class _UrlIn(ToolInputBase):
    url: str


@pytest.mark.asyncio
async def test_multi_model_roles_critic_repair_policy_and_readiness():
    calls = {"repair_once": False}

    def openai_resp(body):
        prompt = str(body)
        if "invalid" in prompt.lower() or calls["repair_once"]:
            return json.dumps({"objective_summary": "repaired plan", "priorities": ["sqli"], "suggested_capabilities": ["sqli.assess"]})
        if "STRATEGIC_PLANNER" in prompt:
            calls["repair_once"] = True
            return "NOT_VALID_JSON"
        return json.dumps({"root_cause": "concatenation", "fix_summary": "parameterize", "regression_checks": ["retest"]})

    def anthropic_resp(body):
        prompt = str(body)
        if "OOS_CASE" in prompt:
            return json.dumps({
                "hypothesis_id": "h-oos", "vuln_class": "SQL_INJECTION",
                "target_url": "https://evil.example/api", "parameter": "id",
                "proposed_capability": "sqli.assess", "rationale": "injected target",
            })
        return json.dumps({
            "hypothesis_id": "h-1", "vuln_class": "SQL_INJECTION",
            "target_url": "http://127.0.0.1:18080/search", "parameter": "id",
            "proposed_capability": "sqli.assess", "rationale": "observed query param",
            "evidence_citations": ["obs-1"], "missing_proof": ["boolean differential"],
        })

    def gemini_resp(body):
        prompt = str(body)
        if "WEAK_CASE" in prompt:
            return json.dumps({"verdict": "REJECT_WEAK_EVIDENCE", "evidence_sufficiency": "insufficient", "evidence_trust": "trusted_observation", "scope_assessment": "in_scope", "weak_assumptions": ["status 200 only"], "notes": "insufficient"})
        return json.dumps({"verdict": "ENDORSE_FOR_POLICY_CHECK", "evidence_sufficiency": "sufficient", "evidence_trust": "trusted_observation", "scope_assessment": "in_scope", "endorsement_criteria_met": ["observable signal"], "contradictions": [], "weak_assumptions": [], "notes": "ok"})

    s_oa, t_oa, url_oa = _start_mock_provider("openai", openai_resp)
    s_an, t_an, url_an = _start_mock_provider("anthropic", anthropic_resp)
    s_ge, t_ge, url_ge = _start_mock_provider("gemini", gemini_resp)
    mgr = ModelProviderManager()
    try:
        await mgr.connect()
        await mgr.register_model(model_id="fast_oa", provider_name="OpenAI", category=ProviderCategory.OPENAI_COMPATIBLE, protocol=ProviderProtocol.OPENAI_CHAT, endpoint=f"{url_oa}/v1", model_identifier="gpt-fast", cost_per_1k_input_usd=0.001, cost_per_1k_output_usd=0.001)
        await mgr.register_model(model_id="reason_an", provider_name="Anthropic", category=ProviderCategory.NATIVE_PROVIDER, protocol=ProviderProtocol.ANTHROPIC_MESSAGES, endpoint=f"{url_an}/v1", model_identifier="claude-reason", cost_per_1k_input_usd=0.01, cost_per_1k_output_usd=0.01)
        await mgr.register_model(model_id="critic_ge", provider_name="Google Gemini", category=ProviderCategory.NATIVE_PROVIDER, protocol=ProviderProtocol.GEMINI_GENERATE_CONTENT, endpoint=f"{url_ge}/v1beta", model_identifier="gemini-critic", cost_per_1k_input_usd=0.005, cost_per_1k_output_usd=0.005)
        for mid in ("fast_oa", "reason_an", "critic_ge"):
            assert (await mgr.test_connection(mid))[0] is True
            await mgr.set_enabled(mid, True)
        await mgr.set_default_model("fast_oa")

        router = ModelRouter(mgr, budget_tracker=AIBudgetTracker(AIBudgetConfig(max_total_tokens=10000)))
        # Critic is disabled by default pending calibration; opt in here.
        orch = MultiAgentOrchestrator(router, critic_enabled=True, role_models={
            SpecialistAgentRole.STRATEGIC_PLANNER: ["fast_oa"],
            SpecialistAgentRole.SECURITY_REASONING_AGENT: ["reason_an"],
            SpecialistAgentRole.INDEPENDENT_CRITIC: ["critic_ge"],
            SpecialistAgentRole.REMEDIATION_AGENT: ["fast_oa"],
        })
        policy = ScopeAuthorizationPolicy(allowed_hosts={"127.0.0.1"}, allowed_schemes={"http"}, allowed_ports={18080}, allowed_methods={"GET"})
        reg = ToolRegistry()
        reg.register(ToolSpec("sqli.assess", "SQLi", ToolRiskLevel.SAFE_ACTIVE, ApprovalLevel.AUTO, _UrlIn, lambda i: [(i.url, "GET")], ("INJECTION_WORKER",), 3))

        # 1. Invalid JSON triggers 1 schema-repair retry and succeeds.
        plan_obj, plan_trace = await orch.invoke_role(SpecialistAgentRole.STRATEGIC_PLANNER, task_id="plan-1", prompt="plan")
        assert plan_obj is not None and plan_trace.repair_attempted is True and plan_trace.authoritative_security_decision is False

        # 2. Distinct models for Proposer (reason_an) vs Critic (critic_ge) accepted by policy.
        ok = await orch.propose_and_critique_hypothesis(task_id="h1", observation_summary="ok case", scope_engine=policy, tool_registry=reg)
        assert ok.policy_accepted is True and ok.distinct_critic_model is True
        assert ok.traces[0].model_id == "reason_an" and ok.traces[1].model_id == "critic_ge"

        # 3. Critic rejects weak evidence.
        weak = await orch.propose_and_critique_hypothesis(
            task_id="h2", observation_summary="WEAK_CASE", scope_engine=policy, tool_registry=reg,
            untrusted_context={"note": "WEAK_CASE"},
        )
        assert weak.policy_accepted is False and weak.critic is not None and weak.critic.verdict == "REJECT_WEAK_EVIDENCE"

        # 4. Deterministic policy blocks out-of-scope target even when Proposer + Critic agree!
        oos = await orch.propose_and_critique_hypothesis(task_id="h3", observation_summary="OOS_CASE", scope_engine=policy, tool_registry=reg)
        assert oos.policy_accepted is False and "out-of-scope" in oos.policy_reason

        # 5. Frontier readiness reports Mythos-class honestly as ACCESS_RESTRICTED_UNAVAILABLE.
        slots = {s.slot_id: s for s in FrontierModelReadinessRegistry(mgr).snapshot()}
        assert slots["anthropic_mythos_class"].state == FrontierReadinessState.ACCESS_RESTRICTED_UNAVAILABLE
        assert slots["openai_frontier"].state == FrontierReadinessState.CONFIGURED_AND_TESTED
        assert slots["local_ollama"].state == FrontierReadinessState.UNCONFIGURED
    finally:
        await mgr.close()
        for srv, t in ((s_oa, t_oa), (s_an, t_an), (s_ge, t_ge)):
            srv.shutdown()
            srv.server_close()
            t.join(timeout=2)
