# Phase 18 — Architecture Changes

Date: 2026-12-26. No second assessment engine was created; Adapter 1/3 responsibilities were not moved into Adapter 2; the canonical RequestEngine, ScopeEngine, BudgetManager, ToolRegistry, ApprovalGate, Candidate→Finding lifecycle, and deterministic verifiers remain authoritative. Models/planners still cannot confirm findings.

## 1. Governed authenticated sessions in CLI assess/retest (`adapters/adapter2/cli.py`)
- New flags: `--session-file`, `--session-identity` (assess + retest).
- `_SessionEngineWrapper` delegates every request to the inner canonical `RequestEngine` unchanged (scope/DNS-pinning/TLS/redirect/budget enforcement inside the engine), merging `SessionVault.headers_for_request` output only when the identity is ACTIVE, the URL is scope-authorized, and the origin matches the session's allowed origins. Per-request adapter headers win case-insensitively.
- Session files are local JSON (gitignored `*.session.json`); values are registered for redaction by `SessionVault._scrub_and_register_headers` and never logged. Invalid/missing files fail closed (exit 2, engine closed).
- Tests: `tests/test_phase18_session_cli.py` (5 passed).

## 2. External-tool governed adapter (`adapters/adapter2/nuclei_adapter.py`, Phase 19)
- Fixed docker executable + fixed argv array, `shell=False`, pinned image `projectdiscovery/nuclei:v3.11.1`, lab loopback network only, `--read-only`, templates volume (read-write only at `/tmp/nuclei-templates`), tmpfs `/tmp`, `--cap-drop ALL`, `no-new-privileges`, memory/CPU/PID caps, `-duc -no-interactsh`, intrusive template tags excluded, rate/concurrency/timeout bounded.
- Pre-spawn gates: ScopeEngine authorization of the exact URL, loopback host restriction, published-port→lab-service mapping (`SERVICE_MAP`); anything else is denied without spawning.
- Output contract: JSONL parsed into `NucleiObservation` records (`kind: EXTERNAL_OBSERVATION_NOT_VERIFIED`), deduplicated, size/count-capped, URLs redacted, extracted values registered for redaction and not echoed. Handler returns `ToolExecutionResult` with `coverage_outcome=SKIPPED`, `requests_spent=0` (scanner-internal requests are bounded/recorded as an upper-bound estimate, not silently charged to the shared budget), and never creates Findings or candidates. Registered as `external.nuclei.observe` (`SAFE_ACTIVE`, `OPERATOR_REQUIRED`, recon worker only) — planner cannot invoke it without an operator grant (`--approve-tool`).
- Tests: `tests/test_phase19_nuclei_adapter.py` (6 passed: mapping/dedupe, out-of-scope no-spawn, timeout, missing executable, invalid/oversized output, redaction, registry approval gating).

## 3. Exposure-assessor content signatures (`exposure_assessor.py`, Phase 20 fix landed in Phase 19 branch)
- HTTP 200 is no longer sufficient: each exposure category requires a body signature (JSON OpenAPI/Swagger descriptor or Swagger-UI bundle; KEY=VALUE config lines; JSON/Prometheus/KEY=VALUE debug; non-HTML backup/repo bodies). Synthetic canaries bypass signature checks (the canary is the signature) and remain redacted.
- SPA application shells (Juice `<app-root>`, generic `id="root"` shells) that fail signatures are `REJECTED` with an explicit SPA-fallback reason instead of VERIFIED findings.
- New default probes adopted from Nuclei comparison: `/api-docs/swagger.json`, `/metrics`.
- Tests: `tests/test_phase20_exposure_spa.py` (SPA REJECTED vs real signatures VERIFIED); Phase 11/13 suites still pass.

## 4. Lab infrastructure changes (`lab/`)
- `phase18_setup_accounts.py`: synthetic account provisioning + session-file generation (gitignored credentials; prints statuses only).
- `phase18_bola_tests.py`: deterministic crAPI A/B authorization tests (status/marker-only output).
- `docker-compose.yml`: crAPI rc8 env alignment + `/app/health.sh` healthchecks + Mongo auth env; workshop ordered after identity-healthy (migration race); WAF `waf_logs` volume removed (uid-101 log permission failure); CMDi fixture service (profile `cmdi-fixture`, non-root, read-only, cap-drop ALL, 128 MB/0.5 CPU/64 PIDs, loopback-only publish).
- `cmdi-fixture/`: minimal Python HTTP fixture — vulnerable `/cmd` (shell interpolation, printf-only) + reflection-only `/safe` negative control + `/health`.
- `waf/crs-setup.override.conf`: added REQUEST_URI path-canary rule 990103 (phase 1); existing rules/CRS untouched.
- `lab-scope.json`: added fixture port 19099 (additive only).
- `run-phase18-e2e.ps1`: tracked Phase 18 E2E runner (fresh scan IDs, artifacts/phase18/).

## Intentionally unchanged
Core Engine lifecycle, `request.py`, `scope.py`, `budget.py`, planner/worker semantics, retest runners, reporter formats, Adapter 1/3 code. Tool count 24 → 25 is the only registry-size change (Phase 17 test updated with rationale comment).
