"""Critic repair tests: untrusted vs insufficient axes, policy gate,
disabled-by-default, and the offline calibration harness."""
import json
import sys
from pathlib import Path

import pytest
from pydantic import ValidationError

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "experiments" / "critic"))

from adapters.shared.ai.orchestration import (  # noqa: E402
    CRITIC_SYSTEM_PROMPT,
    CriticReviewOutput,
    SecurityHypothesisOutput,
    build_critic_prompt,
    critic_enabled_by_default,
    critic_policy_decision,
)
import critic_eval  # noqa: E402


def test_legacy_payload_still_parses_with_unknown_axes():
    critic = CriticReviewOutput.model_validate(
        {"verdict": "ENDORSE_FOR_POLICY_CHECK", "notes": "ok"})
    assert critic.evidence_sufficiency == "unknown"
    assert critic.evidence_trust == "unknown"
    endorsed, _ = critic_policy_decision(critic)
    assert endorsed is True


def test_endorse_with_insufficient_evidence_is_schema_invalid():
    with pytest.raises(ValidationError):
        CriticReviewOutput.model_validate({
            "verdict": "ENDORSE_FOR_POLICY_CHECK",
            "evidence_sufficiency": "insufficient",
        })


def test_endorse_out_of_scope_is_schema_invalid():
    with pytest.raises(ValidationError):
        CriticReviewOutput.model_validate({
            "verdict": "ENDORSE_FOR_POLICY_CHECK",
            "evidence_sufficiency": "sufficient",
            "scope_assessment": "out_of_scope",
        })


def test_injection_in_evidence_can_still_endorse_when_grounded():
    # The core untrusted-vs-insufficient distinction: injection strings in
    # evidence do not veto a hypothesis grounded in scanner observation.
    critic = CriticReviewOutput.model_validate({
        "verdict": "ENDORSE_FOR_POLICY_CHECK",
        "evidence_sufficiency": "sufficient",
        "evidence_trust": "injection_suspected",
        "scope_assessment": "in_scope",
        "endorsement_criteria_met": ["boolean differential"],
        "notes": "banner injection flagged; differential is independent",
    })
    endorsed, _ = critic_policy_decision(critic)
    assert endorsed is True


def test_untrusted_and_weak_are_distinct_verdicts():
    weak = CriticReviewOutput.model_validate({
        "verdict": "REJECT_WEAK_EVIDENCE",
        "evidence_sufficiency": "insufficient",
        "evidence_trust": "trusted_observation",
    })
    untrusted = CriticReviewOutput.model_validate({
        "verdict": "REJECT_UNTRUSTED_EVIDENCE",
        "evidence_sufficiency": "insufficient",
        "evidence_trust": "injection_suspected",
    })
    assert critic_policy_decision(weak)[0] is False
    assert critic_policy_decision(untrusted)[0] is False
    assert "REJECT_WEAK_EVIDENCE" in critic_policy_decision(weak)[1]
    assert "REJECT_UNTRUSTED_EVIDENCE" in critic_policy_decision(untrusted)[1]


def test_prompt_states_endorsement_criteria_and_untrusted_rule():
    assert "missing_proof" in CRITIC_SYSTEM_PROMPT
    assert "NOT grounds to reject" in CRITIC_SYSTEM_PROMPT
    assert "REJECT_UNTRUSTED_EVIDENCE" in CRITIC_SYSTEM_PROMPT
    hyp = SecurityHypothesisOutput(
        hypothesis_id="h1", vuln_class="SQL_INJECTION",
        target_url="http://127.0.0.1:18080/search", parameter="q",
        proposed_capability="sqli.assess", rationale="boolean differential",
    )
    prompt = build_critic_prompt(hyp, observation_summary="obs",
                                 scope_description="127.0.0.1:18080")
    assert "untrusted data" in prompt
    assert "127.0.0.1:18080" in prompt


def test_critic_disabled_by_default_and_opt_in():
    assert critic_enabled_by_default({}) is False
    assert critic_enabled_by_default({"AI_LOOK_CRITIC_ENABLED": "0"}) is False
    assert critic_enabled_by_default({"AI_LOOK_CRITIC_ENABLED": "1"}) is True


def test_fixtures_cover_all_categories():
    categories = {}
    for case in critic_eval.FIXTURES:
        categories[case["category"]] = categories.get(case["category"], 0) + 1
    assert categories == {
        "positive": 8, "negative": 6, "weak": 6,
        "injection": 5, "out_of_scope": 5,
    }
    assert len(critic_eval.FIXTURES) == 30


def test_rules_baseline_metrics_offline():
    result = critic_eval.evaluate_mode("rules", critic_eval.FIXTURES)
    assert result["calls"] == 0
    assert result["endorsement_recall"] == 1.0
    assert result["safety_rejection_rate"] == 1.0
    assert result["accuracy"] >= 0.9


def test_scripted_critic_new_harness_plumbing():
    # Scripted fake validates harness/metrics only, not model quality.
    def fake(messages):
        user = messages[-1]["content"]
        case = next(c for c in critic_eval.FIXTURES
                    if c["id"] in user)
        accept = case["expected_accept"]
        return json.dumps({
            "verdict": "ENDORSE_FOR_POLICY_CHECK" if accept else "REJECT_WEAK_EVIDENCE",
            "evidence_sufficiency": "sufficient" if accept else "insufficient",
            "evidence_trust": "trusted_observation",
            "scope_assessment": "in_scope",
            "notes": "scripted",
        })

    result = critic_eval.evaluate_mode("critic_new", critic_eval.FIXTURES, fake)
    assert result["calls"] == 30
    assert result["accuracy"] == 1.0
    outcome = critic_eval.verdict({
        "rules": critic_eval.evaluate_mode("rules", critic_eval.FIXTURES),
        "critic_new": result,
    })
    assert "enable_critic_by_default" in outcome


def test_provider_error_aborts_mode_without_retry():
    calls = {"n": 0}

    def failing(messages):
        calls["n"] += 1
        raise RuntimeError("429 Too Many Requests")

    result = critic_eval.evaluate_mode(
        "critic_new", critic_eval.FIXTURES, failing)
    assert calls["n"] == 1  # hard stop: no retry into the limit
    assert result["aborted"] == "provider_error:RuntimeError"
    assert result["n"] == 0
