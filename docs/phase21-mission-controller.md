# Phase 21 — Autonomous Mission Controller

**Module:** `adapters/adapter2/mission.py`  
**UI Read Model:** `adapters/adapter2/mission_view.py`  
**CLI:** `main.py mission {run,resume,status}`  
**Tests:** `tests/test_phase21_mission_controller.py`

## Capabilities Implemented
- **First-class `MissionRecord` & `MissionStatus`:** `CREATED`, `AUTHORIZATION_REQUIRED`, `READY`, `RUNNING`, `PAUSED`, `WAITING_APPROVAL`, `BLOCKED`, `COMPLETED`, `FAILED`, `CANCELLED`, `INTERRUPTED` with enforced transition table (`InvalidMissionTransitionError`).
- **Persistent DAG Task Graph (`MissionTask`):** Dependencies (`depends_on`), evidence prerequisites, DFS cycle rejection (`TaskDependencyCycleError`), canonical SHA-256 `idempotency_key` deduplication (completed tasks never re-run without explicit `reopen_reason`), priorities, info gain, retry budgets, and deadlines.
- **Coverage-Aware Deterministic Scheduler (`MissionScheduler`):** Promotes `PENDING -> READY` only when prerequisites, evidence, scope authorization, and non-`FORBIDDEN` tool checks pass; blocks dependent tasks when prerequisites terminally fail (no deadlocks); rejects AI priority hints targeting unknown/non-ready tasks.
- **SQLite Persistence, Atomic CAS Leases & Crash Recovery (`MissionStore` / `MissionController`):** `PRAGMA foreign_keys = ON`, WAL mode, 128-bit `fencing_token` checks (`StaleFencingTokenError`), durable checkpoints, append-only `mission_events`, `scope_policy_digest` drift detection on resume (`ScopePolicyDriftError`), and `recover_interrupted_tasks()` reclaiming crashed leases without re-executing `COMPLETED` tasks.
- **Operator UI Read Model (`MissionDashboardReadModel`):** Exposes DAG, asset summary, `untested_families` honesty warning, `WAITING_APPROVAL` separation, and confirmed-vs-candidate separation.
