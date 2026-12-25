# Sprint 1 — Integration & Hardening

## Scope & Summary

Sprint 1 focused on stabilizing the existing repository foundation (`Phases 0–6`) and hardening the AI analysis boundary without adding new scanners, CLI/API surfaces, ML, or RAG.

### What Was Done
1. **Clean Test Collection (`pytest.ini`)**
   - Added `testpaths = tests` to `pytest.ini` so running `pytest` from the repository root collects `tests/` only and ignores archived `_legacy/test_core_engine.py`.
   - Kept `_legacy/` intact as archived history.

2. **AI Client & Configuration Wiring (`config.py`, `config.yaml`, `core_engine.py`, `main.py`)**
   - Added `config.py` with Pydantic-validated `Settings` (`app`, `database`, `ai`, `scan`) loaded via `yaml.safe_load`.
   - Rejected secret keys (`api_key`, `token`, `password`, `secret`, etc.) inside `config.yaml`; optional AI API keys are read only from `AI_LOOK_AI_API_KEY`.
   - Updated `AIAnalysisLayer` to default to `trust_env=False` (preventing implicit `HTTP_PROXY`/`HTTPS_PROXY` hijacking of local LLM connections) and to allow `proxy` only via explicit config.
   - When `ai.enabled` is `false`, `AIAnalysisLayer` creates no `httpx.AsyncClient` and makes zero network calls.
   - Wired `main.py` to load `config.yaml`, configure logging, ensure the SQLite parent directory exists, and initialize `FindingsPipeline.from_settings(settings)` (also fixing the prior `pipeline.db` attribute mismatch to `pipeline.db_manager`).
   - Added `pyyaml` to `requirements.txt` and `requirements-dev.txt` consistently.

3. **Untrusted Evidence & Prompt Injection Defense (`ai_security.py`)**
   - Added `prepare_untrusted_evidence()` reusing `sanitize_snippet` and `redact_url` from `adapters/adapter2/redaction.py`.
   - Bounded evidence item count (`max_items=10`), per-item length (`max_item_chars=500`), and total payload size (`max_total_chars=3000`) with explicit truncation tracking.
   - Added heuristic `detect_prompt_injection()` telemetry flags (`ignore_previous_instructions`, `system_prompt_exfiltration`, `tool_execution_request`, `role_override`, `status_or_severity_manipulation`). **Note:** regex detection is a defense-in-depth/telemetry signal only, not a complete prompt-injection defense.
   - Separated system instructions from untrusted data using `system`/`user` messages and `<untrusted_evidence>` delimiters (escaping any literal delimiter tags in the evidence).

4. **Structured LLM Output Contract & Validator (`ai_security.py`, `core_engine.py`)**
   - Replaced free-text LLM acceptance with strict `AIAnalysisDraft` JSON validation (`extra="forbid"`).
   - Allowed fields only: `explanation`, `remediation_steps`, `retest_steps`, `citations`, `cwe_id`, `cvss_score`.
   - Rejected any `tool_calls`, `function_call`, `actions`, `commands`, `execute`, or nested tool/action keys, as well as any mismatch in `cwe_id` or `cvss_score` against the original `Finding`.
   - Preserved original `Finding` authority fields (`status`, `severity`, `confidence`, `target`, `parameter`, `fingerprint`, `cwe_id`, `cvss_score`) on both validation success and failure; on failure/timeout, `ai_interpretation` is not saved and `requires_human_review = True`.
   - On success, `ai_interpretation` is formatted structurally and `remediation` is populated only if empty.

5. **Transparent Priority Baseline (`core_engine.py`)**
   - Extended `RiskScoringEngine` with `calculate_priority()` (called by `calculate_risk()`), computing `priority_score` (0–100) and `priority_reasons` from `severity`, `confidence`, `cvss_score` (if present), `status`, and `observation_status`.
   - Kept `risk_score` and existing DB/report contracts intact; candidates (`OPEN`) are never excluded and `CONFIRMED` findings are never cancelled.

6. **Phase 6 Chromium Portability (`adapters/adapter2/xss_verification.py`, `config.yaml`)**
   - Investigated `BLOCKED` outcomes on Linux containers and environments without Playwright Chromium: `chromium_sandbox=True` fails in unprivileged containers lacking user namespaces, and missing Chromium binaries fail browser launch.
   - Kept `chromium_sandbox=True` as the secure default. Added explicit opt-in `disable_sandbox_for_dev: bool = False` (and `scan.browser_disable_sandbox_for_dev: false` in `config.yaml`) with a logged security warning when enabled.
   - Added `failure_category` on `XSSVerificationReport` (`"browser_unavailable"` vs `"verification_blocked"` vs `"not_verified"`) while preserving `XSSVerificationOutcome.BLOCKED` for backward compatibility.

---

### What Was NOT Done (Out of Scope)
- No new crawler, CLI, or HTTP service API.
- No SAST/SCA execution or SSRF/LFI/CMDi verification workflows.
- No Classical ML, dataset training, RAG, fine-tuning, or agent planner.
- No dashboard, website, or mobile implementation.
- No renaming of `adapter1`/`adapter2`/`adapter3` or broad refactoring.

---

### Architectural Decisions
1. **Separate `config.py` and `ai_security.py` modules:** Keeps `core_engine.py` concise and avoids circular imports while allowing direct unit testing of config validation and AI guardrails.
2. **Reuse `adapters/adapter2/redaction.py` directly:** Avoided duplicating secret-redaction regexes (`sanitize_snippet`, `redact_url`).
3. **`failure_category` field instead of changing `XSSVerificationOutcome.BLOCKED`:** Existing Phase 6 tests (`test_browser_startup_failure_is_blocked_and_never_promotes`) assert `outcome == XSSVerificationOutcome.BLOCKED` when browser startup fails. Adding `failure_category` distinguishes `browser_unavailable` vs `verification_blocked` vs `not_verified` without breaking existing contracts.

---

### Remaining Risks & Team Decisions Needed
1. **Chromium Sandbox in CI / Containers:** Default `chromium_sandbox=True` requires user namespaces on Linux containers or a Windows/desktop runner with `playwright install chromium`. The team should decide how CI runners will provision Chromium (privileged/rootless userns vs dedicated runner) rather than enabling `browser_disable_sandbox_for_dev: true` in shared environments.
2. **Windows SQLite Teardown & TLS Local Fixture:** During baseline runs on Windows, several existing Phase 4/5/6 tests hit `PermissionError: [WinError 32]` during `os.unlink(server.db_path)` in test fixture teardown, and two `test_phase3_request.py` local TLS tests failed with `ConnectError`. These pre-existing environment/fixture issues were not altered in Sprint 1.
3. **LICENSE Decision (Team Action Required):** The repository currently has no `LICENSE` file. Options for the team to choose from:
   - **MIT License:** Permissive, simple, allows commercial and private use with attribution.
   - **Apache-2.0:** Permissive with explicit patent grant and notice preservation; common for security/cloud tooling.
   - **GPL-3.0 / AGPL-3.0:** Strong copyleft requiring derivative works (and network-hosted services under AGPL) to remain open source.
   - **Proprietary / All Rights Reserved:** Keep closed-source until the team finalizes distribution terms.


---

## Sprint 1.1 + Sprint 2 follow-up

Sprint 1.1 wired `scan.browser_disable_sandbox_for_dev` through settings,
pipeline, adapter context, orchestrator, and `XSSVerifier`; persisted
`priority_score`/`priority_reasons` in SQLite with additive migration; and
fixed fixture server teardown so handler threads finish before the SQLite
fixture file is removed on Windows.

Sprint 2 added `scanner.py`, `adapters/adapter2/crawler.py`, `lab.py`, and CLI
commands in `main.py`:

```powershell
.venv\Scripts\python.exe main.py benchmark --json reports\benchmark.json
.venv\Scripts\python.exe main.py scan https://example.test/ --authorized --json reports\scan.json --csv reports\findings.csv
```

The scan fails closed without `--authorized`, defaults scope to the target
host/port, crawls same-origin only within page/depth/time/request budgets,
discovers links/query inputs/forms, runs WAF/fingerprint observation plus
existing SQLi/XSS verification for GET inputs, and reports findings,
candidates, coverage, skipped/blocked work, request count, duration, and
priority. POST forms are discovered and explicitly skipped in Sprint 2.
