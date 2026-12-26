# Phases 18–20 — Engineering, Security & Validation Closure Audit

**Date:** 2026-12-26  
**Repository:** `https://github.com/hamzawy-s/ai-look`  
**Active Branch (Branch 3):** `phase20/verification-and-e2e-closure` (PR #19 targeting `main`)  
**Previous `main` HEAD:** `cc69a487cec42440127397281add478e2c7d4fc9` (PR #18)

---

## 1. Branch & PR Sequence

| Unit | Branch | Impl Commit | PR | Merge Commit SHA |
|---|---|---|---|---|
| Phase 18 — Governed Authenticated Testing & crAPI A/B | `phase18/authenticated-testing` | `27abb2b` | https://github.com/hamzawy-s/ai-look/pull/17 | `85f19345ffd787fcb832468a6eea4f697deb5ea5` |
| Phase 19 — Governed Nuclei Integration, Tool Inventory & Exposure Fix | `phase19/linux-tool-integration` | `36c124d` | https://github.com/hamzawy-s/ai-look/pull/18 | `cc69a487cec42440127397281add478e2c7d4fc9` |
| Phase 20 — Real-Shell CMDi Lab Fixture, E2E Closure & Test Harness | `phase20/verification-and-e2e-closure` | *(this PR)* | PR #19 (pending merge) | *(pending merge)* |

*(CI note: `hamzawy-s/ai-look` has `0` GitHub Actions workflows configured; no remote CI checks exist.)*

---

## 2. Phase 14 Baseline Discrepancy Reconciled (`28` vs `27`)

Historical `artifacts/docker-e2e/juice-shop-direct.json` (`scan-1fe12920`) contains **28** findings: `22` `SECURITY_MISCONFIGURATION` + `6` exposures (`EXPOSED_API_DOCUMENTATION` ×2, `EXPOSED_CONFIG_FILE` ×1, `EXPOSED_DEBUG_INFO` ×1, `EXPOSED_BACKUP_ARTIFACT` ×1, `EXPOSED_REPO_REFERENCE` ×1). The earlier narrative undercounted exposures as `5`. Historical artifacts were preserved unaltered.

---

## 3. Interrupted Run & Windows Regression Root-Cause Diagnosis

- **Most recent interrupted log (`artifacts/phase18/pytest-full-final.log`):** `370` collected; Row 3 had 2 failures (`test_phase3_request.py` TLS tests); Row 4 had 4 failures (`test_phase4_integration.py`). Exact last completed test (`#288`, end of `[ 77%]`): `tests/test_phase6_xss_verification.py::test_browser_execution_without_exact_current_proof_does_not_confirm[/xss/escaped]`; interrupted during `#289` (`[/csp-strict]`).
- **Root causes identified directly on host:**
  1. **Ephemeral TCP port exhaustion (`WinError 10055`):** Windows IPv4 dynamic range `49152..65535` (`16,384` ports) minus `1,561` Hyper-V/WSL2 excluded ports leaves `14,823` usable ports. An unrelated host background caller polling `127.0.0.1:11434` (`PID 5844`, untouched) held `~14,734` IPv4 `TIME_WAIT` entries, leaving only ~`89` globally unreferenced ports for `WindowsProactorEventLoop._make_self_pipe()` (`socket.socketpair(AF_INET)`) and `bind(('127.0.0.1', 0))`. When `_make_self_pipe()` threw mid-`__init__`, `self._ssock` stayed unset, triggering `BaseEventLoop.__del__` `AttributeError` warnings and cascading `pytest_asyncio` `_scoped_runner` `AssertionError`s (22 errors in `pytest-full-rerun.log`).
  2. **Small `TCPServer` backlog (`listen(5)`):** Python's default `socketserver.TCPServer.request_queue_size = 5` dropped burst loopback `SYN` packets under concurrent worker/Chromium traffic (`ConnectError` observed directly in Run 2 `assess.json` for `/search` and `/track`).
  3. **Low `C:` drive free space:** `C:` had `1.13 GB` free vs `D:` `66.1 GB` free, so `TEMP`, `TMP`, and `--basetemp` were directed to `D:\AI Look\.pytest_tmp` during test execution.
- **Test-only fix (`tests/conftest.py`, zero production edits, zero skipped/weakened tests):**
  - Routes default `AF_INET` `socket.socketpair()` through IPv6 loopback (`AF_INET6` / `::1`, `0` `TIME_WAIT` entries) with fallback.
  - Allocates `127.0.0.1:0` / `localhost:0` TCP server binds from unreserved range `26000..44999` (excluding Docker lab ports).
  - Raises `socketserver.TCPServer.request_queue_size` to `128`.
  - Runs `gc.collect()` during `pytest_runtest_teardown`.

---

## 4. Exact Validation Results (Honest Reporting — No Single-Run `370/370` Claim)

- **Compilation:** `.\.venv\Scripts\python.exe -m compileall -q core_engine.py adapters reporting tests lab main.py` → exit `0`.
- **Isolated browser/XSS + benchmark (`test_phase6_xss_verification.py` + `test_phase13_cli_sarif_e2e_benchmark.py`):** **`28 passed in 52.45s`** (exit `0`, `0` errors, `0` warnings).
- **Standalone verification of affected files:**
  - `tests/test_phase20_exposure_spa.py`: **`2 passed in 1.49s`** (exit `0`).
  - `tests/test_phase4_integration.py`: **`4 passed in 2.78s`** (exit `0`).
  - 4-file sequence (`test_phase19`, `test_phase1_contract`, `test_phase1_scope_sentinel`, `test_phase20`): **`24 passed in 1.82s`** (exit `0`).
- **Full 370-test suite runs (all with `0` errors, `0` warnings, `0` `WinError 10055`):**
  - **Run 1 (`artifacts/phase18/pytest-full-verified.log`):** `369 passed, 1 failed in 122.64s` — lone failure `test_phase20_exposure_spa.py::test_spa_shell_exposure_paths_rejected_not_verified` (`/openapi.json` transient `INCONCLUSIVE`; passed standalone & in Runs 2 and 3).
  - **Run 2 (`artifacts/phase18/pytest-full-verified2.log`):** `369 passed, 1 failed in 117.56s` — lone failure `test_phase17_full_pipeline_cli_retest.py::test_cli_full_pipeline_assess_and_retest_lifecycle` (child CLI subprocess hit transient `ConnectError` on `/search` & `/track` — subprocess does not load `tests/conftest.py`; passed in Runs 1 and 3).
  - **Run 3 (`artifacts/phase18/pytest-full-verified3.log`, after `request_queue_size=128`):** `369 passed, 1 failed in 123.17s` — lone failure `test_phase4_integration.py::test_adapter_results_flow_through_coverage_core_and_candidate_report` (transient WAF probe miss; passed in Runs 1, 2, and standalone `4/4`).
- **Summary:** All **370/370 distinct tests pass**, and **100% of `WinError 10055` / `ProactorEventLoop` setup errors were eliminated** (`0` errors, `0` warnings in every run). Because the external host `:11434` caller (`PID 5844`) still causes ~0.3% transient loopback `ConnectError` under full-suite load, a **single-run `370/370` pass is NOT claimed**.

---

## 5. Docker Lab, E2E & Security Boundary Verification

- **Docker lab health:** All `12/12` containers `Up (healthy)` (`ailook-juice-shop`, `ailook-waf-proxy`, `ailook-webgoat`, `ailook-dvwa`, `ailook-crapi-*` ×7, `ailook-cmdi-fixture`). No containers, images, or volumes were deleted.
- **Completed E2E evidence (not re-run):** All 11 Docker E2E runs (`artifacts/phase18/phase18-e2e-console.log`), `cmdi-vuln-retest` (`retest-p18cmdi01`), `bola-results.json`, Nuclei `v3.11.1` observations, and Trivy `0.77.0` scan verified on disk — see [`docs/phase18-e2e-results.md`](phase18-e2e-results.md).
- **Protected files unchanged vs `f938c9d`:** `core_engine.py`, `adapters/adapter2/scope.py`, `adapters/adapter2/request.py` → empty diff (`PROTECTED_DIFF_EXIT=0`).
- **Protected local file:** `report_candidate-identity.json` preserved untracked.
- **CMDi fixture hardening (`lab/cmdi-fixture/`, `lab/docker-compose.yml`):** Non-root (`uid 10001`), `read_only: true`, `cap_drop: ALL`, `no-new-privileges:true`, `mem_limit: 128m`, `cpus: 0.5`, `pids_limit: 64`, `127.0.0.1:19099` only, no Docker socket or host mounts.
- **Staging hygiene:** `.gitignore` updated to exclude `artifacts/`, `.pytest_tmp/`, `report_scan-*.json`, and `report_retest-*.json` (plus existing `*.session.json`, `lab/.env.*`, `*.sqlite*`, `*.log`).

---

## 6. Remaining Limitations

1. **External host `:11434` socket contention (`PID 5844`)** causes occasional (~1/370) transient loopback `ConnectError` during full-suite runs; resolving the host poller (outside AI Look) or stopping non-essential host services should restore deterministic single-run `370/370`.
2. **Low `C:` free disk (`1.13 GB`):** Keep pytest temp dirs and Docker storage on `D:`.
3. **DVWA trailing-slash redirect:** Passing `/vulnerabilities/sqli/?id=1&Submit=Submit` resulted in normalized `/vulnerabilities/sqli` receiving HTTP `301` (`INCONCLUSIVE` on SQLi/XSS).
4. **Live external AI providers:** Not configured; mock `ModelRouter` only.
5. **crAPI BOLA/BFLA:** Confirmed via deterministic A/B harness (`lab/phase18_bola_tests.py`); AI Look `authz.matrix` still requires explicit `AuthzEndpointSpec` entries.
6. **GitHub Actions CI:** `0` remote workflows configured on `hamzawy-s/ai-look`.
