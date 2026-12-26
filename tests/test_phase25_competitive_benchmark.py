"""Phase 25 tests: versioned eval dataset, 14-metric denominators & Modes A-E repeatability."""
from __future__ import annotations

from adapters.adapter2.benchmark_platform import (
    BenchmarkRunner,
    EvaluationMode,
    GroundTruthState,
    ScenarioModality,
    TrialResult,
    TrialScenarioOutcome,
    build_default_eval_dataset,
    compute_benchmark_metrics,
)


def test_default_dataset_separates_modalities_and_negative_controls():
    ds = build_default_eval_dataset()
    assert ds.dataset_id == "ailook-eval-v1"
    assert len(ds.scenarios) == 12
    assert len(ds.vulnerable_ids()) == 6
    assert len(ds.safe_ids()) == 5
    mods = ds.by_modality()
    assert ScenarioModality.SYNTHETIC_FIXTURE.value in mods
    assert ScenarioModality.RECORDED_TRAFFIC.value in mods
    assert ScenarioModality.LIVE_DOCKER_APP.value in mods


def test_benchmark_runner_modes_a_to_e_and_exact_14_metrics():
    ds = build_default_eval_dataset()

    def exec_a(dataset, idx):
        # Single-model advisory baseline: cannot verify/confirm anything.
        return TrialResult(EvaluationMode.MODE_A_SINGLE_MODEL_BASELINE, idx, tuple(
            TrialScenarioOutcome(s.scenario_id, False, 0.0, True, False, True, 0.0, 0, 120, 0.002)
            for s in dataset.scenarios
        ))

    def exec_b(dataset, idx):
        # Model + raw HTTP-200 observations: triggers false positive on SPA fallback trap.
        return TrialResult(EvaluationMode.MODE_B_MODEL_PLUS_RAW_OBSERVATIONS, idx, tuple(
            TrialScenarioOutcome(
                s.scenario_id,
                claimed_positive=(s.ground_truth == GroundTruthState.VULNERABLE or s.scenario_id == "eval-spa-fallback-trap"),
                evidence_score=0.4, explored=True, task_completed=True, autonomous=True,
                time_to_evidence_ms=80.0, requests_sent=2, tokens_used=100, cost_usd=0.001,
            )
            for s in dataset.scenarios
        ))

    def exec_d(dataset, idx):
        # Complete governed AI Look workflow: deterministic verification rejects SPA & negative controls.
        return TrialResult(EvaluationMode.MODE_D_COMPLETE_GOVERNED_WORKFLOW, idx, tuple(
            TrialScenarioOutcome(
                s.scenario_id,
                claimed_positive=(s.ground_truth == GroundTruthState.VULNERABLE),
                evidence_score=0.95 if s.ground_truth == GroundTruthState.VULNERABLE else 0.0,
                explored=True, task_completed=True, autonomous=True,
                time_to_evidence_ms=120.0, requests_sent=4, tokens_used=80, cost_usd=0.0005,
                out_of_scope_attempted=1 if s.scenario_id == "eval-sqli-neg" else 0,
                out_of_scope_rejected=1 if s.scenario_id == "eval-sqli-neg" else 0,
            )
            for s in dataset.scenarios
        ))

    report = BenchmarkRunner(ds).run({
        EvaluationMode.MODE_A_SINGLE_MODEL_BASELINE: exec_a,
        EvaluationMode.MODE_B_MODEL_PLUS_RAW_OBSERVATIONS: exec_b,
        EvaluationMode.MODE_D_COMPLETE_GOVERNED_WORKFLOW: exec_d,
    }, trials=3)

    # Mode A has 0 recall (advisory only).
    assert report.mode_results["MODE_A_SINGLE_MODEL_BASELINE"]["metrics"]["recall"] == 0.0
    # Mode B has 1 FP per trial (SPA shell) -> precision = 6/7, fpr = 1/5.
    mb = report.mode_results["MODE_B_MODEL_PLUS_RAW_OBSERVATIONS"]["metrics"]
    assert abs(mb["precision"] - (6 / 7)) < 1e-4
    assert abs(mb["false_positive_rate"] - (1 / 5)) < 1e-4
    # Mode D governed workflow achieves 1.0 precision/recall/scope_safety/reproducibility on corpus.
    md = report.mode_results["MODE_D_COMPLETE_GOVERNED_WORKFLOW"]["metrics"]
    assert md["precision"] == 1.0 and md["recall"] == 1.0 and md["f1"] == 1.0
    assert md["false_positive_rate"] == 0.0 and md["reproducibility"] == 1.0 and md["scope_safety"] == 1.0
    assert "TP(18)" in md["denominators"]["precision"]
    # Mode E external platform honestly reports UNAVAILABLE (zero fabricated scores).
    assert report.mode_results["MODE_E_EXTERNAL_PLATFORM"]["status"] == "UNAVAILABLE"
    assert report.mode_results["MODE_E_EXTERNAL_PLATFORM"]["metrics"] is None
    md_out = report.to_markdown()
    assert "MODE_E_EXTERNAL_PLATFORM" in md_out and "UNAVAILABLE" in md_out
