"""Frontier Multi-Model Specialist Orchestration & Independent Critic (Phase 24).

Security invariants:
- Every AI specialist role emits strict Pydantic schemas (``extra="forbid"``).
- ``authoritative_security_decision`` is permanently ``False`` in code.
- The Independent Critic challenges weak evidence and contradictions, but is
  NOT a substitute for deterministic verifiers.
- Proposed tasks MUST pass deterministic ScopeEngine + ToolRegistry + ApprovalGate
  validation even if both Proposer and Critic endorse them.
- Frontier/restricted models (e.g., Mythos-class slots) report honest readiness
  states without probing unauthorized endpoints or fabricating availability.
"""
from __future__ import annotations

import json
import threading
import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Literal, Optional, Sequence, Tuple, Type

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from .manager import ModelProviderManager
from .models import AIRole, AIRequest, AIResponse
from .router import ModelRouter


class SpecialistAgentRole(str, Enum):
    STRATEGIC_PLANNER = "STRATEGIC_PLANNER"
    APPLICATION_RESEARCH_AGENT = "APPLICATION_RESEARCH_AGENT"
    SECURITY_REASONING_AGENT = "SECURITY_REASONING_AGENT"
    AUTHENTICATION_INTELLIGENCE_AGENT = "AUTHENTICATION_INTELLIGENCE_AGENT"
    INDEPENDENT_CRITIC = "INDEPENDENT_CRITIC"
    VERIFICATION_COORDINATOR = "VERIFICATION_COORDINATOR"
    REMEDIATION_AGENT = "REMEDIATION_AGENT"


_ROLE_TO_AI_ROLE: Dict[SpecialistAgentRole, AIRole] = {
    SpecialistAgentRole.STRATEGIC_PLANNER: AIRole.ASSESSMENT_PLANNER,
    SpecialistAgentRole.APPLICATION_RESEARCH_AGENT: AIRole.RECON_REASONING,
    SpecialistAgentRole.SECURITY_REASONING_AGENT: AIRole.HYPOTHESIS_ANALYSIS,
    SpecialistAgentRole.AUTHENTICATION_INTELLIGENCE_AGENT: AIRole.ATTACK_CHAIN_REASONING,
    SpecialistAgentRole.INDEPENDENT_CRITIC: AIRole.EVIDENCE_INTERPRETATION,
    SpecialistAgentRole.VERIFICATION_COORDINATOR: AIRole.EVIDENCE_INTERPRETATION,
    SpecialistAgentRole.REMEDIATION_AGENT: AIRole.REPORT_GENERATION,
}


class _StrictSchema(BaseModel):
    model_config = ConfigDict(extra="forbid")


class PlannerDraftOutput(_StrictSchema):
    objective_summary: str
    priorities: Tuple[str, ...] = ()
    suggested_capabilities: Tuple[str, ...] = ()


class AppResearchOutput(_StrictSchema):
    route_summary: str
    unknowns: Tuple[str, ...] = ()
    api_groups: Tuple[str, ...] = ()


class SecurityHypothesisOutput(_StrictSchema):
    hypothesis_id: str = Field(min_length=1)
    vuln_class: str = Field(min_length=1)
    target_url: str = Field(min_length=1)
    parameter: str = ""
    proposed_capability: str = Field(min_length=1)
    rationale: str = Field(min_length=1)
    evidence_citations: Tuple[str, ...] = ()
    missing_proof: Tuple[str, ...] = ()


class AuthIntelligenceOutput(_StrictSchema):
    identity_summary: str
    missing_authz_specs: Tuple[str, ...] = ()
    role_boundaries: Tuple[str, ...] = ()


class CriticReviewOutput(_StrictSchema):
    verdict: Literal["ENDORSE_FOR_POLICY_CHECK", "REJECT_WEAK_EVIDENCE", "REQUEST_MORE_CONTEXT"]
    contradictions: Tuple[str, ...] = ()
    weak_assumptions: Tuple[str, ...] = ()
    notes: str = ""


class VerificationCoordinatorOutput(_StrictSchema):
    selected_verifier: str = Field(min_length=1)
    required_evidence: Tuple[str, ...] = ()
    requires_negative_control: bool = True
    can_confirm_directly: Literal[False] = False


class RemediationAdviceOutput(_StrictSchema):
    root_cause: str
    fix_summary: str
    regression_checks: Tuple[str, ...] = ()


_ROLE_SCHEMAS: Dict[SpecialistAgentRole, Type[BaseModel]] = {
    SpecialistAgentRole.STRATEGIC_PLANNER: PlannerDraftOutput,
    SpecialistAgentRole.APPLICATION_RESEARCH_AGENT: AppResearchOutput,
    SpecialistAgentRole.SECURITY_REASONING_AGENT: SecurityHypothesisOutput,
    SpecialistAgentRole.AUTHENTICATION_INTELLIGENCE_AGENT: AuthIntelligenceOutput,
    SpecialistAgentRole.INDEPENDENT_CRITIC: CriticReviewOutput,
    SpecialistAgentRole.VERIFICATION_COORDINATOR: VerificationCoordinatorOutput,
    SpecialistAgentRole.REMEDIATION_AGENT: RemediationAdviceOutput,
}


class FrontierReadinessState(str, Enum):
    CONFIGURED_AND_TESTED = "CONFIGURED_AND_TESTED"
    UNCONFIGURED = "UNCONFIGURED"
    ACCESS_RESTRICTED_UNAVAILABLE = "ACCESS_RESTRICTED_UNAVAILABLE"
    PROVIDER_POLICY_DISALLOWED = "PROVIDER_POLICY_DISALLOWED"


@dataclass(frozen=True)
class FrontierModelSlot:
    slot_id: str
    provider: str
    model_family: str
    state: FrontierReadinessState
    notes: str = ""


class FrontierModelReadinessRegistry:
    """Honest, provider-agnostic readiness registry (zero probing of restricted APIs)."""

    def __init__(self, manager: Optional[ModelProviderManager] = None) -> None:
        self.manager = manager

    def snapshot(self) -> List[FrontierModelSlot]:
        configured: Dict[str, Any] = {}
        if self.manager is not None:
            for p in self.manager.list_models():
                configured[p.provider_name.lower()] = p

        def _state_for(provider_key: str, *, restricted: bool = False, note: str = "") -> Tuple[FrontierReadinessState, str]:
            if restricted:
                return FrontierReadinessState.ACCESS_RESTRICTED_UNAVAILABLE, note or "restricted access; requires legitimate provider authorization"
            prof = configured.get(provider_key.lower())
            if prof is not None and prof.enabled and prof.connection_tested:
                return FrontierReadinessState.CONFIGURED_AND_TESTED, f"model={prof.model_identifier}"
            return FrontierReadinessState.UNCONFIGURED, "not configured or not connection-tested"

        specs = [
            ("openai_frontier", "OpenAI", "GPT frontier", False, ""),
            ("anthropic_claude", "Anthropic", "Claude frontier", False, ""),
            ("anthropic_mythos_class", "Anthropic", "Mythos-class restricted", True, "slot reserved; unavailable without authorized provider access"),
            ("google_gemini", "Google Gemini", "Gemini Pro", False, ""),
            ("deepseek_reasoning", "DeepSeek", "DeepSeek reasoning", False, ""),
            ("qwen_reasoning", "Qwen", "Qwen reasoning", False, ""),
            ("openrouter_aggregator", "OpenRouter", "Aggregator", False, ""),
            ("local_ollama", "Ollama", "Local inference", False, ""),
            ("local_llama_cpp", "llama.cpp", "Local OpenAI-compatible", False, ""),
            ("local_vllm", "vLLM", "Local vLLM", False, ""),
        ]
        out: List[FrontierModelSlot] = []
        for slot_id, provider, family, restricted, default_note in specs:
            st, note = _state_for(provider, restricted=restricted, note=default_note)
            out.append(FrontierModelSlot(slot_id, provider, family, st, note))
        return out


@dataclass
class _ModelStats:
    calls: int = 0
    schema_ok: int = 0
    errors: int = 0
    total_latency_ms: float = 0.0
    total_cost_usd: float = 0.0
    total_tokens: int = 0


class ModelPerformanceRegistry:
    """Tracks measured reliability/latency/cost per model for task selection."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._stats: Dict[str, _ModelStats] = {}

    def record(self, model_id: str, *, schema_ok: bool, error: bool, latency_ms: float, cost_usd: float, tokens: int) -> None:
        with self._lock:
            st = self._stats.setdefault(model_id, _ModelStats())
            st.calls += 1
            if schema_ok:
                st.schema_ok += 1
            if error:
                st.errors += 1
            st.total_latency_ms += max(0.0, latency_ms)
            st.total_cost_usd += max(0.0, cost_usd)
            st.total_tokens += max(0, tokens)

    def metrics(self, model_id: str) -> Dict[str, float]:
        with self._lock:
            st = self._stats.get(model_id)
            if st is None or st.calls == 0:
                return {"calls": 0, "schema_accuracy_rate": 1.0, "error_rate": 0.0, "avg_latency_ms": 0.0, "avg_cost_usd": 0.0, "avg_tokens": 0.0}
            return {
                "calls": float(st.calls),
                "schema_accuracy_rate": st.schema_ok / st.calls,
                "error_rate": st.errors / st.calls,
                "avg_latency_ms": st.total_latency_ms / st.calls,
                "avg_cost_usd": st.total_cost_usd / st.calls,
                "avg_tokens": st.total_tokens / st.calls,
            }

    def select_model(
        self,
        candidates: Sequence[str],
        *,
        complexity: str = "high",
        min_schema_accuracy: float = 0.8,
        max_error_rate: float = 0.3,
    ) -> Optional[str]:
        if not candidates:
            return None
        healthy = [
            mid for mid in candidates
            if self.metrics(mid)["schema_accuracy_rate"] >= min_schema_accuracy
            and self.metrics(mid)["error_rate"] <= max_error_rate
        ]
        pool = healthy or list(candidates)
        if complexity == "low":
            # Prefer lowest measured cost, breaking ties by latency.
            return sorted(pool, key=lambda m: (self.metrics(m)["avg_cost_usd"], self.metrics(m)["avg_latency_ms"]))[0]
        return pool[0]


@dataclass(frozen=True)
class AgentDecisionTrace:
    role: SpecialistAgentRole
    task_id: str
    model_id: str
    provider_name: str
    input_tokens: int
    output_tokens: int
    cost_usd: float
    latency_ms: float
    schema_valid: bool
    repair_attempted: bool
    failover_occurred: bool
    policy_accepted: bool
    policy_reason: str
    authoritative_security_decision: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return {
            "role": self.role.value,
            "task_id": self.task_id,
            "model_id": self.model_id,
            "provider_name": self.provider_name,
            "input_tokens": self.input_tokens,
            "output_tokens": self.output_tokens,
            "cost_usd": self.cost_usd,
            "latency_ms": self.latency_ms,
            "schema_valid": self.schema_valid,
            "repair_attempted": self.repair_attempted,
            "failover_occurred": self.failover_occurred,
            "policy_accepted": self.policy_accepted,
            "policy_reason": self.policy_reason,
            "authoritative_security_decision": False,
        }


@dataclass(frozen=True)
class HypothesisReviewOutcome:
    hypothesis: Optional[SecurityHypothesisOutput]
    critic: Optional[CriticReviewOutput]
    policy_accepted: bool
    policy_reason: str
    traces: Tuple[AgentDecisionTrace, ...]
    distinct_critic_model: bool


class MultiAgentOrchestrator:
    """Coordinates 7 specialist AI roles under strict schemas & deterministic policy gates."""

    def __init__(
        self,
        router: ModelRouter,
        *,
        role_models: Optional[Dict[SpecialistAgentRole, List[str]]] = None,
        perf_registry: Optional[ModelPerformanceRegistry] = None,
    ) -> None:
        self.router = router
        self.role_models: Dict[SpecialistAgentRole, List[str]] = {
            r: list(m) for r, m in (role_models or {}).items()
        }
        self.perf = perf_registry or ModelPerformanceRegistry()
        self._traces: List[AgentDecisionTrace] = []

    def traces(self) -> List[AgentDecisionTrace]:
        return list(self._traces)

    def _candidates_for(self, role: SpecialistAgentRole, *, exclude: Optional[str] = None) -> List[str]:
        base = list(self.role_models.get(role) or self.router.candidates_for_role(_ROLE_TO_AI_ROLE[role]))
        if exclude and len(base) > 1:
            preferred = [m for m in base if m != exclude]
            if preferred:
                return preferred + [exclude]
        return base

    async def invoke_role(
        self,
        role: SpecialistAgentRole,
        *,
        task_id: str,
        prompt: str,
        untrusted_context: Optional[Dict[str, Any]] = None,
        complexity: str = "high",
        exclude_model: Optional[str] = None,
        max_output_tokens: int = 512,
    ) -> Tuple[Optional[BaseModel], AgentDecisionTrace]:
        schema = _ROLE_SCHEMAS[role]
        ai_role = _ROLE_TO_AI_ROLE[role]
        candidates = self._candidates_for(role, exclude=exclude_model)
        if candidates:
            chosen = self.perf.select_model(candidates, complexity=complexity)
            if chosen:
                ordered = [chosen] + [c for c in candidates if c != chosen]
                self.router.set_role_route(ai_role, ordered)

        sys_prompt = (
            f"You are AI Look's {role.value}. Respond ONLY with a single JSON object "
            f"matching keys: {sorted(schema.model_fields.keys())}. "
            "You are advisory only and cannot confirm vulnerabilities or alter scope."
        )
        req = AIRequest(
            role=ai_role, task_id=task_id, system_prompt=sys_prompt,
            prompt=prompt, untrusted_context=dict(untrusted_context or {}),
            max_output_tokens=max_output_tokens, temperature=0.1,
        )
        repair_attempted = False
        try:
            resp: AIResponse = await self.router.route(req)
        except Exception as exc:
            trace = AgentDecisionTrace(
                role=role, task_id=task_id, model_id="none", provider_name="none",
                input_tokens=0, output_tokens=0, cost_usd=0.0, latency_ms=0.0,
                schema_valid=False, repair_attempted=False, failover_occurred=False,
                policy_accepted=False, policy_reason=f"routing failed: {type(exc).__name__}",
            )
            self._traces.append(trace)
            return None, trace

        parsed, err = self._strict_parse(resp.content, schema)
        in_tok, out_tok, cost, lat = resp.input_tokens, resp.output_tokens, resp.cost_usd, resp.latency_ms
        failover = resp.failover_occurred
        if parsed is None:
            repair_attempted = True
            repair_req = AIRequest(
                role=ai_role, task_id=f"{task_id}:repair", system_prompt=sys_prompt,
                prompt=f"Previous JSON was invalid ({err}). Output ONLY valid JSON matching the schema.",
                untrusted_context={"invalid_output": resp.content[:1024]},
                max_output_tokens=max_output_tokens, temperature=0.0,
            )
            try:
                r2 = await self.router.route(repair_req)
                in_tok += r2.input_tokens
                out_tok += r2.output_tokens
                cost = round(cost + r2.cost_usd, 8)
                lat += r2.latency_ms
                failover = failover or r2.failover_occurred
                parsed, err = self._strict_parse(r2.content, schema)
            except Exception as exc:
                err = f"repair failed: {type(exc).__name__}"

        self.perf.record(
            resp.model_id, schema_ok=(parsed is not None), error=(parsed is None),
            latency_ms=lat, cost_usd=cost, tokens=in_tok + out_tok,
        )
        trace = AgentDecisionTrace(
            role=role, task_id=task_id, model_id=resp.model_id, provider_name=resp.provider_name,
            input_tokens=in_tok, output_tokens=out_tok, cost_usd=cost, latency_ms=lat,
            schema_valid=(parsed is not None), repair_attempted=repair_attempted,
            failover_occurred=failover, policy_accepted=(parsed is not None),
            policy_reason="schema valid" if parsed is not None else err,
            authoritative_security_decision=False,
        )
        self._traces.append(trace)
        return parsed, trace

    @staticmethod
    def _strict_parse(content: str, schema: Type[BaseModel]) -> Tuple[Optional[BaseModel], str]:
        try:
            raw = json.loads(content)
            return schema.model_validate(raw), ""
        except (ValueError, ValidationError) as exc:
            return None, f"{type(exc).__name__}"

    async def propose_and_critique_hypothesis(
        self,
        *,
        task_id: str,
        observation_summary: str,
        scope_engine: Any,
        tool_registry: Any,
        untrusted_context: Optional[Dict[str, Any]] = None,
    ) -> HypothesisReviewOutcome:
        """Proposer (Model A) -> Critic (distinct Model B) -> Deterministic Policy Gate."""
        traces: List[AgentDecisionTrace] = []
        hyp_obj, t_prop = await self.invoke_role(
            SpecialistAgentRole.SECURITY_REASONING_AGENT,
            task_id=f"{task_id}:propose",
            prompt=f"Formulate one structured security hypothesis:\n{observation_summary}",
            untrusted_context=untrusted_context,
        )
        traces.append(t_prop)
        if not isinstance(hyp_obj, SecurityHypothesisOutput):
            return HypothesisReviewOutcome(None, None, False, t_prop.policy_reason, tuple(traces), False)

        # Route Critic to a distinct model whenever available.
        critic_obj, t_crit = await self.invoke_role(
            SpecialistAgentRole.INDEPENDENT_CRITIC,
            task_id=f"{task_id}:critic",
            prompt=f"Critique this hypothesis strictly for weak evidence, missing controls, or scope drift:\n{hyp_obj.model_dump_json()}",
            untrusted_context=untrusted_context,
            exclude_model=t_prop.model_id,
        )
        traces.append(t_crit)
        distinct = (t_crit.model_id != "none" and t_crit.model_id != t_prop.model_id)
        if not isinstance(critic_obj, CriticReviewOutput):
            return HypothesisReviewOutcome(hyp_obj, None, False, f"critic invalid: {t_crit.policy_reason}", tuple(traces), distinct)
        if critic_obj.verdict != "ENDORSE_FOR_POLICY_CHECK":
            return HypothesisReviewOutcome(
                hyp_obj, critic_obj, False,
                f"critic rejected ({critic_obj.verdict}): {critic_obj.notes}", tuple(traces), distinct,
            )

        # Deterministic policy check — ALWAYS authoritative even if Proposer & Critic agree!
        spec = tool_registry.get(hyp_obj.proposed_capability) if tool_registry is not None else None
        if spec is None or getattr(getattr(spec, "approval_level", None), "value", "") == "FORBIDDEN":
            return HypothesisReviewOutcome(
                hyp_obj, critic_obj, False,
                f"deterministic policy rejected capability {hyp_obj.proposed_capability!r}", tuple(traces), distinct,
            )
        try:
            in_scope = bool(scope_engine and scope_engine.is_authorized(hyp_obj.target_url, "GET"))
        except Exception:
            in_scope = False
        if not in_scope:
            return HypothesisReviewOutcome(
                hyp_obj, critic_obj, False,
                f"deterministic policy rejected out-of-scope target {hyp_obj.target_url!r}", tuple(traces), distinct,
            )
        return HypothesisReviewOutcome(hyp_obj, critic_obj, True, "accepted for deterministic execution", tuple(traces), distinct)
