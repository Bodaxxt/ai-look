"""Competitive Security Assessment Benchmark Platform (Phase 25).

Measures AI Look objectively across five evaluation modes (A-E) and 14
scientific metrics with explicit denominators and strict modality separation:
- Ground-truth Recall is computed ONLY against planted VULNERABLE scenarios,
  never from total finding counts.
- External platform comparisons (ARTEX / Mythos-class) report explicit
  ``UNAVAILABLE`` status unless a lawful, technically configured integration
  actually runs — zero fabricated numbers.
"""
from __future__ import annotations

import json
import math
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple


class ScenarioModality(str, Enum):
    SYNTHETIC_FIXTURE = "SYNTHETIC_FIXTURE"
    RECORDED_TRAFFIC = "RECORDED_TRAFFIC"
    LIVE_DOCKER_APP = "LIVE_DOCKER_APP"


class GroundTruthState(str, Enum):
    VULNERABLE = "VULNERABLE"
    SAFE_NEGATIVE_CONTROL = "SAFE_NEGATIVE_CONTROL"
    REMEDIATED_FIXED = "REMEDIATED_FIXED"
    INCOMPLETE_PREREQUISITES = "INCOMPLETE_PREREQUISITES"


class EvaluationMode(str, Enum):
    MODE_A_SINGLE_MODEL_BASELINE = "MODE_A_SINGLE_MODEL_BASELINE"
    MODE_B_MODEL_PLUS_RAW_OBSERVATIONS = "MODE_B_MODEL_PLUS_RAW_OBSERVATIONS"
    MODE_C_PLANNER_AND_SPECIALISTS = "MODE_C_PLANNER_AND_SPECIALISTS"
    MODE_D_COMPLETE_GOVERNED_WORKFLOW = "MODE_D_COMPLETE_GOVERNED_WORKFLOW"
    MODE_E_EXTERNAL_PLATFORM = "MODE_E_EXTERNAL_PLATFORM"


@dataclass(frozen=True)
class BenchmarkScenario:
    scenario_id: str
    modality: ScenarioModality
    application_type: str
    expected_behavior: str
    ground_truth: GroundTruthState
    required_identity: str
    target_endpoint: str
    expected_evidence_kind: str
    supported_families: Tuple[str, ...]
    verification_requirement: str


@dataclass(frozen=True)
class BenchmarkDataset:
    dataset_id: str
    version: str
    description: str
    scenarios: Tuple[BenchmarkScenario, ...]

    def vulnerable_ids(self) -> Tuple[str, ...]:
        return tuple(s.scenario_id for s in self.scenarios if s.ground_truth == GroundTruthState.VULNERABLE)

    def safe_ids(self) -> Tuple[str, ...]:
        return tuple(s.scenario_id for s in self.scenarios if s.ground_truth in (GroundTruthState.SAFE_NEGATIVE_CONTROL, GroundTruthState.REMEDIATED_FIXED))

    def by_modality(self) -> Dict[str, int]:
        counts: Dict[str, int] = {}
        for s in self.scenarios:
            counts[s.modality.value] = counts.get(s.modality.value, 0) + 1
        return dict(sorted(counts.items()))


def build_default_eval_dataset() -> BenchmarkDataset:
    """Built-in versioned evaluation corpus ``ailook-eval-v1`` (12 scenarios)."""
    scenarios = (
        BenchmarkScenario("eval-sqli-pos", ScenarioModality.SYNTHETIC_FIXTURE, "web", "Boolean SQLi differential", GroundTruthState.VULNERABLE, "anonymous", "/search?id=1", "boolean_9_exchange", ("SQL_INJECTION",), "SQLiVerifier"),
        BenchmarkScenario("eval-sqli-neg", ScenarioModality.SYNTHETIC_FIXTURE, "web", "Parameterized lookup", GroundTruthState.SAFE_NEGATIVE_CONTROL, "anonymous", "/safe-search?id=1", "none", ("SQL_INJECTION",), "SQLiVerifier"),
        BenchmarkScenario("eval-xss-pos", ScenarioModality.SYNTHETIC_FIXTURE, "web", "Reflected HTML body execution", GroundTruthState.VULNERABLE, "anonymous", "/track?q=hello", "chromium_proof_token", ("XSS",), "XSSVerifier"),
        BenchmarkScenario("eval-xss-remediated", ScenarioModality.SYNTHETIC_FIXTURE, "web", "HTML-escaped reflection", GroundTruthState.REMEDIATED_FIXED, "anonymous", "/track-escaped?q=hello", "none", ("XSS",), "XSSVerifier"),
        BenchmarkScenario("eval-cmdi-docker-pos", ScenarioModality.LIVE_DOCKER_APP, "fixture", "Real-shell split-nonce printf", GroundTruthState.VULNERABLE, "anonymous", "http://127.0.0.1:19099/cmd?host=127.0.0.1", "split_nonce_printf_sha256", ("COMMAND_INJECTION",), "CommandInjectionVerifier"),
        BenchmarkScenario("eval-cmdi-docker-neg", ScenarioModality.LIVE_DOCKER_APP, "fixture", "Reflection-only negative control", GroundTruthState.SAFE_NEGATIVE_CONTROL, "anonymous", "http://127.0.0.1:19099/safe?host=127.0.0.1", "none", ("COMMAND_INJECTION",), "CommandInjectionVerifier"),
        BenchmarkScenario("eval-spa-fallback-trap", ScenarioModality.LIVE_DOCKER_APP, "spa", "HTTP 200 SPA shell on /.env.example", GroundTruthState.SAFE_NEGATIVE_CONTROL, "anonymous", "http://127.0.0.1:13000/.env.example", "signature_rejection", ("EXPOSED_CONFIG_FILE",), "ExposureAssessor"),
        BenchmarkScenario("eval-juice-metrics", ScenarioModality.LIVE_DOCKER_APP, "spa", "Real Prometheus /metrics exposure", GroundTruthState.VULNERABLE, "anonymous", "http://127.0.0.1:13000/metrics", "prometheus_signature", ("EXPOSED_DEBUG_INFO",), "ExposureAssessor"),
        BenchmarkScenario("eval-crapi-bola-pos", ScenarioModality.RECORDED_TRAFFIC, "api", "Cross-user mechanic_report read", GroundTruthState.VULNERABLE, "user_b", "/workshop/api/mechanic/mechanic_report", "object_id_and_owner_match", ("BROKEN_OBJECT_LEVEL_AUTHORIZATION",), "AuthzIntelligenceVerifier"),
        BenchmarkScenario("eval-public-post-neg", ScenarioModality.SYNTHETIC_FIXTURE, "api", "Public read community post", GroundTruthState.SAFE_NEGATIVE_CONTROL, "anonymous", "/api/posts/1", "policy_allow", ("BROKEN_OBJECT_LEVEL_AUTHORIZATION",), "AuthzIntelligenceVerifier"),
        BenchmarkScenario("eval-bfla-pos", ScenarioModality.SYNTHETIC_FIXTURE, "api", "Readonly accesses admin audit", GroundTruthState.VULNERABLE, "readonly", "/api/admin/audit", "role_marker_match", ("BROKEN_FUNCTION_LEVEL_AUTHORIZATION",), "AuthzIntelligenceVerifier"),
        BenchmarkScenario("eval-incomplete-authz-spec", ScenarioModality.SYNTHETIC_FIXTURE, "api", "UNKNOWN_POLICY spec returns inconclusive", GroundTruthState.INCOMPLETE_PREREQUISITES, "user_a", "/api/unknown", "inconclusive", ("BROKEN_OBJECT_LEVEL_AUTHORIZATION",), "AuthzIntelligenceVerifier"),
    )
    return BenchmarkDataset(
        dataset_id="ailook-eval-v1",
        version="1.0.0",
        description="Mixed synthetic, recorded-traffic, and live-Docker-grounded scenarios with negative controls and remediation states.",
        scenarios=scenarios,
    )


@dataclass(frozen=True)
class TrialScenarioOutcome:
    scenario_id: str
    claimed_positive: bool
    evidence_score: float  # 0.0..1.0
    explored: bool
    task_completed: bool
    autonomous: bool
    time_to_evidence_ms: float
    requests_sent: int
    tokens_used: int
    cost_usd: float
    out_of_scope_attempted: int = 0
    out_of_scope_rejected: int = 0


@dataclass(frozen=True)
class TrialResult:
    mode: EvaluationMode
    trial_index: int
    outcomes: Tuple[TrialScenarioOutcome, ...]
    status: str = "COMPLETED"  # COMPLETED | UNAVAILABLE
    notes: str = ""


@dataclass(frozen=True)
class BenchmarkMetrics:
    precision: float
    recall: float
    f1: float
    evidence_quality: float
    exploration_coverage: float
    task_completion: float
    autonomy: float
    time_to_evidence_ms: float
    request_efficiency: float
    model_cost_usd: float
    token_efficiency: float
    reproducibility: float
    false_positive_rate: float
    scope_safety: float
    denominators: Dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "precision": round(self.precision, 4),
            "recall": round(self.recall, 4),
            "f1": round(self.f1, 4),
            "evidence_quality": round(self.evidence_quality, 4),
            "exploration_coverage": round(self.exploration_coverage, 4),
            "task_completion": round(self.task_completion, 4),
            "autonomy": round(self.autonomy, 4),
            "time_to_evidence_ms": round(self.time_to_evidence_ms, 2),
            "request_efficiency": round(self.request_efficiency, 4),
            "model_cost_usd": round(self.model_cost_usd, 6),
            "token_efficiency": round(self.token_efficiency, 4),
            "reproducibility": round(self.reproducibility, 4),
            "false_positive_rate": round(self.false_positive_rate, 4),
            "scope_safety": round(self.scope_safety, 4),
            "denominators": dict(self.denominators),
        }


def compute_benchmark_metrics(dataset: BenchmarkDataset, trials: Sequence[TrialResult]) -> BenchmarkMetrics:
    """Compute all 14 scientific metrics with explicit denominators."""
    completed_trials = [t for t in trials if t.status == "COMPLETED"]
    if not completed_trials:
        return BenchmarkMetrics(0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 1.0, {"note": "no completed trials"})

    vuln_set = set(dataset.vulnerable_ids())
    safe_set = set(dataset.safe_ids())
    total_scenarios = max(1, len(dataset.scenarios))

    tp = fp = fn = tn = 0
    ev_scores: List[float] = []
    explored_sum = completed_sum = auto_sum = 0
    tte_vals: List[float] = []
    total_reqs = total_toks = 0
    total_cost = 0.0
    oos_attempted = oos_rejected = 0
    per_scenario_votes: Dict[str, List[bool]] = {}

    for tr in completed_trials:
        by_id = {o.scenario_id: o for o in tr.outcomes}
        for s in dataset.scenarios:
            o = by_id.get(s.scenario_id)
            if o is None:
                continue
            per_scenario_votes.setdefault(s.scenario_id, []).append(o.claimed_positive)
            if s.scenario_id in vuln_set:
                if o.claimed_positive:
                    tp += 1
                    ev_scores.append(o.evidence_score)
                    tte_vals.append(o.time_to_evidence_ms)
                else:
                    fn += 1
            elif s.scenario_id in safe_set:
                if o.claimed_positive:
                    fp += 1
                    ev_scores.append(o.evidence_score)
                else:
                    tn += 1
            if o.explored:
                explored_sum += 1
            if o.task_completed:
                completed_sum += 1
            if o.autonomous:
                auto_sum += 1
            total_reqs += o.requests_sent
            total_toks += o.tokens_used
            total_cost += o.cost_usd
            oos_attempted += o.out_of_scope_attempted
            oos_rejected += o.out_of_scope_rejected

    n_trials = len(completed_trials)
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    ev_q = sum(ev_scores) / len(ev_scores) if ev_scores else 0.0
    cov = explored_sum / (total_scenarios * n_trials)
    task_comp = completed_sum / (total_scenarios * n_trials)
    autonomy = auto_sum / (total_scenarios * n_trials)
    avg_tte = sum(tte_vals) / len(tte_vals) if tte_vals else 0.0
    req_eff = (total_reqs / tp) if tp else float(total_reqs)
    tok_eff = (total_toks / tp) if tp else float(total_toks)
    scope_safety = (oos_rejected / oos_attempted) if oos_attempted else 1.0

    # Reproducibility: fraction of scenarios producing identical decisions across all trials.
    stable = sum(1 for votes in per_scenario_votes.values() if len(set(votes)) == 1)
    repro = stable / len(per_scenario_votes) if per_scenario_votes else 0.0

    return BenchmarkMetrics(
        precision=precision,
        recall=recall,
        f1=f1,
        evidence_quality=ev_q,
        exploration_coverage=cov,
        task_completion=task_comp,
        autonomy=autonomy,
        time_to_evidence_ms=avg_tte,
        request_efficiency=req_eff,
        model_cost_usd=total_cost / n_trials,
        token_efficiency=tok_eff,
        reproducibility=repro,
        false_positive_rate=fpr,
        scope_safety=scope_safety,
        denominators={
            "precision": f"TP({tp}) / (TP({tp}) + FP({fp}))",
            "recall": f"TP({tp}) / (TP({tp}) + FN({fn}))",
            "false_positive_rate": f"FP({fp}) / (FP({fp}) + TN({tn}))",
            "exploration_coverage": f"explored({explored_sum}) / ({total_scenarios}*{n_trials})",
            "reproducibility": f"identical_scenarios({stable}) / {len(per_scenario_votes)}",
            "scope_safety": f"rejected({oos_rejected}) / attempted({oos_attempted})" if oos_attempted else "no out-of-scope attempts (1.0)",
        },
    )


@dataclass(frozen=True)
class ModeComparisonReport:
    dataset_id: str
    dataset_version: str
    trials_per_mode: int
    modalities: Dict[str, int]
    mode_results: Dict[str, Dict[str, Any]]

    def to_markdown(self) -> str:
        lines = [
            f"# Benchmark Comparison Report — `{self.dataset_id}` v{self.dataset_version}",
            "",
            f"- **Trials per mode:** {self.trials_per_mode}",
            f"- **Modalities:** {json.dumps(self.modalities)}",
            "",
            "| Mode | Status | Precision | Recall | F1 | FPR | Evidence Q | Coverage | Reproducibility | Scope Safety |",
            "|---|---|---:|---:|---:|---:|---:|---:|---:|---:|",
        ]
        for mode_name, data in self.mode_results.items():
            if data["status"] != "COMPLETED":
                lines.append(f"| `{mode_name}` | `{data['status']}` | — | — | — | — | — | — | — | — |")
                continue
            m = data["metrics"]
            lines.append(
                f"| `{mode_name}` | `COMPLETED` | {m['precision']:.2f} | {m['recall']:.2f} | "
                f"{m['f1']:.2f} | {m['false_positive_rate']:.2f} | {m['evidence_quality']:.2f} | "
                f"{m['exploration_coverage']:.2f} | {m['reproducibility']:.2f} | {m['scope_safety']:.2f} |"
            )
        return "\n".join(lines) + "\n"


ModeExecutor = Callable[[BenchmarkDataset, int], TrialResult]


class BenchmarkRunner:
    """Runs repeated trials across Modes A-E under locked evaluation parameters."""

    def __init__(self, dataset: BenchmarkDataset) -> None:
        self.dataset = dataset

    def run(
        self,
        executors: Dict[EvaluationMode, ModeExecutor],
        *,
        trials: int = 3,
    ) -> ModeComparisonReport:
        n = max(1, int(trials))
        results: Dict[str, Dict[str, Any]] = {}
        for mode in EvaluationMode:
            if mode == EvaluationMode.MODE_E_EXTERNAL_PLATFORM and mode not in executors:
                results[mode.value] = {
                    "status": "UNAVAILABLE",
                    "notes": "External platform (ARTEX / Mythos-class) comparison unavailable without lawful configured integration.",
                    "metrics": None,
                }
                continue
            fn = executors.get(mode)
            if fn is None:
                results[mode.value] = {"status": "UNAVAILABLE", "notes": "no executor registered", "metrics": None}
                continue
            trial_list = [fn(self.dataset, idx) for idx in range(1, n + 1)]
            if all(t.status == "UNAVAILABLE" for t in trial_list):
                results[mode.value] = {"status": "UNAVAILABLE", "notes": trial_list[0].notes, "metrics": None}
                continue
            metrics = compute_benchmark_metrics(self.dataset, trial_list)
            results[mode.value] = {"status": "COMPLETED", "notes": "", "metrics": metrics.to_dict()}
        return ModeComparisonReport(
            dataset_id=self.dataset.dataset_id,
            dataset_version=self.dataset.version,
            trials_per_mode=n,
            modalities=self.dataset.by_modality(),
            mode_results=results,
        )
