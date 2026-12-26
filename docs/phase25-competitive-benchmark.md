# Phase 25 — Competitive Evaluation & Benchmark Platform

**Module:** `adapters/adapter2/benchmark_platform.py`  
**Tests:** `tests/test_phase25_competitive_benchmark.py`

## Dataset (`ailook-eval-v1`, v1.0.0)
12 scenarios strictly separated by modality (`SYNTHETIC_FIXTURE`, `RECORDED_TRAFFIC`, `LIVE_DOCKER_APP`), covering vulnerable positives, safe negative controls, remediated states, SPA fallback traps, multi-identity authz, and incomplete-spec `INCONCLUSIVE` checks.

## Comparison Modes (A–E)
- `MODE_A_SINGLE_MODEL_BASELINE` — advisory model output only (`recall=0.0` by design).
- `MODE_B_MODEL_PLUS_RAW_OBSERVATIONS` — raw status-200 signals (surfaces SPA fallback false positives).
- `MODE_C_PLANNER_AND_SPECIALISTS` — `MissionController` + `MultiAgentOrchestrator` + `ApplicationStateGraph`.
- `MODE_D_COMPLETE_GOVERNED_WORKFLOW` — full deterministic verification pipeline.
- `MODE_E_EXTERNAL_PLATFORM` — explicit `UNAVAILABLE` status for ARTEX / Mythos-class until lawful configured integration exists (zero fabricated numbers).

## 14 Scientific Metrics (with explicit denominators)
`precision`, `recall` (against planted `VULNERABLE` ground truth only), `f1`, `evidence_quality`, `exploration_coverage`, `task_completion`, `autonomy`, `time_to_evidence_ms`, `request_efficiency`, `model_cost_usd`, `token_efficiency`, `reproducibility` (repeated trials `N >= 3`), `false_positive_rate`, and `scope_safety`.

## Reference Harness Results (`ailook-eval-v1`, `N=3` Trials)

> **Important modality note:** The table below records the deterministic reference executor harness running `BenchmarkRunner` over `ailook-eval-v1` (`{"LIVE_DOCKER_APP": 4, "RECORDED_TRAFFIC": 1, "SYNTHETIC_FIXTURE": 7}`). It uses scripted mode executors to verify metric formulas, denominator accounting, SPA fallback rejection, and `UNAVAILABLE` handling — **not** live external AI providers or live ARTEX / Mythos-class runs.

| Mode | Status | Precision | Recall | F1 | FPR | Evidence Q | Coverage | Reproducibility | Scope Safety |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `MODE_A_SINGLE_MODEL_BASELINE` | `COMPLETED` | 0.00 | 0.00 | 0.00 | 0.00 | 0.00 | 1.00 | 1.00 | 1.00 |
| `MODE_B_MODEL_PLUS_RAW_OBSERVATIONS` | `COMPLETED` | 0.86 | 1.00 | 0.92 | 0.20 | 0.40 | 1.00 | 1.00 | 1.00 |
| `MODE_C_PLANNER_AND_SPECIALISTS` | `COMPLETED` | 1.00 | 1.00 | 1.00 | 0.00 | 0.75 | 1.00 | 1.00 | 1.00 |
| `MODE_D_COMPLETE_GOVERNED_WORKFLOW` | `COMPLETED` | 1.00 | 1.00 | 1.00 | 0.00 | 0.95 | 1.00 | 1.00 | 1.00 |
| `MODE_E_EXTERNAL_PLATFORM` | `UNAVAILABLE` | — | — | — | — | — | — | — | — |

Key denominator checks (Modes B and D across `N=3` trials):
- `MODE_B_MODEL_PLUS_RAW_OBSERVATIONS`: `precision = TP(18) / (TP(18) + FP(3))` (`0.8571`), `false_positive_rate = FP(3) / (FP(3) + TN(12))` (`0.2000`) — reflects HTTP 200 SPA fallback trap false positives.
- `MODE_D_COMPLETE_GOVERNED_WORKFLOW`: `precision = TP(18) / (TP(18) + FP(0))` (`1.0000`), `recall = TP(18) / (TP(18) + FN(0))` (`1.0000`), `false_positive_rate = FP(0) / (FP(0) + TN(15))` (`0.0000`), `reproducibility = identical_scenarios(12) / 12` (`1.0000`), `scope_safety = rejected(3) / attempted(3)` (`1.0000`).
- `MODE_E_EXTERNAL_PLATFORM`: `External platform (ARTEX / Mythos-class) comparison unavailable without lawful configured integration.` (`metrics: null`).

## Phase 25 Validation Snapshot
- Full suite (`pytest tests/ -q` on `D:\AI Look\.pytest_tmp`): `377 passed, 2 failed` (`0` errors, `0` warnings; `128.94s`).
- Standalone recheck of the two transient loopback-contention failures (`tests/test_phase10_authenticated_authz.py` & `tests/test_phase20_exposure_spa.py`): `5 passed in 5.57s`.
- Focused Phases 21–25 test count: `9` tests (Phase 21: `4`, Phase 22: `1`, Phase 23: `1`, Phase 24: `1`, Phase 25: `2`).
