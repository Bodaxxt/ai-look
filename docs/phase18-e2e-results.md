# Phase 18–20 — Full Docker E2E Results

**Date:** 2026-12-26  
**Runner:** [`lab/run-phase18-e2e.ps1`](../lab/run-phase18-e2e.ps1)  
**Scope Policy:** [`lab/lab-scope.json`](../lab/lab-scope.json) (`127.0.0.1` HTTP ports `13000`, `18080`, `18081`, `18888`, `19000`, `19099` only)  
**Artifacts Directory:** `artifacts/phase18/` (untracked by `.gitignore`; zero credentials or raw tokens recorded below)

All 11 Docker E2E assessments were completed against live healthy containers (`12/12` `Up (healthy)`: 11 core/crAPI + `ailook-cmdi-fixture`) using the unified 25-tool CLI pipeline (`main.py assess` with `--session-file` where applicable). Historical Phase 14 artifacts in `artifacts/docker-e2e/` were preserved unaltered.

---

## 1. All 11 Completed Docker E2E Assessments

Source: `artifacts/phase18/phase18-e2e-console.log` and `artifacts/phase18/*.json`.

| # | Target | Scan ID | Mode / Seed | Assets | Findings (`PRESENT`) | Breakdown | Cands | Traces | Reqs | Stop Reason |
|---:|---|---|---|---:|---:|---|---:|---:|---:|---|
| 1 | `juice-direct-unauth` (`:13000/`) | `scan-p18-4688255f` | Unauth, `--check-exposures` | 47 | 28 | 26 `SECURITY_MISCONFIGURATION`, 1 `EXPOSED_API_DOCUMENTATION` (`/api-docs/swagger.json`), 1 `EXPOSED_DEBUG_INFO` (`/metrics`); 6 SPA exposure paths `ABSENT` | 0 | 73 | 72 | `MAX_TURNS_REACHED` |
| 2 | `juice-direct-auth` (`:13000/rest/products/search?q=test`) | `scan-p18-1fa5daed` | Auth (`juice-a`), `--check-exposures --seed-param q=test` | 62 | 28 | 26 headers, 2 real exposures (`/api-docs/swagger.json`, `/metrics`); 6 SPA paths `ABSENT`; `SQLI_DETECTION:ABSENT` (`q=test`); `XSS_REFLECTION:INCONCLUSIVE` (no reflection) | 0 | 76 | 98 | `MAX_TURNS_REACHED` |
| 3 | `juice-waf-unauth` (`:19000/`) | `scan-p18-8531d35b` | Unauth via ModSecurity CRS, `--check-exposures` | 43 | 24 | 22 headers, 2 real exposures (`/api-docs/swagger.json`, `/metrics`); 6 SPA/WAF paths `ABSENT` | 0 | 65 | 62 | `MAX_TURNS_REACHED` |
| 4 | `webgoat-unauth` (`:18080/WebGoat/login`) | `scan-p18-25deb041` | Unauth | 19 | 3 | 3 `SECURITY_MISCONFIGURATION` | 0 | 6 | 6 | `FRONTIER_EXHAUSTED` |
| 5 | `webgoat-auth` (`:18080/WebGoat/start.mvc`) | `scan-p18-2b292d7e` | Auth (`webgoat-a`) | 6 | 1 | 1 `SECURITY_MISCONFIGURATION` | 0 | 2 | 2 | `FRONTIER_EXHAUSTED` |
| 6 | `dvwa-unauth` (`:18081/login.php`) | `scan-p18-e957260a` | Unauth | 18 | 1 | 1 `SECURITY_MISCONFIGURATION` | 0 | 2 | 2 | `FRONTIER_EXHAUSTED` |
| 7 | `dvwa-auth` (`:18081/vulnerabilities/sqli/?id=1&Submit=Submit`) | `scan-p18-9b635fd2` | Auth (`dvwa-a`, security=`low`), `--seed-param id=1` | 7 | 1 | 1 `SECURITY_MISCONFIGURATION`; `SQLI_DETECTION:INCONCLUSIVE: 2`, `XSS_REFLECTION:INCONCLUSIVE: 2` (normalized path `/vulnerabilities/sqli` returned HTTP `301` redirect without trailing slash) | 0 | 6 | 6 | `FRONTIER_EXHAUSTED` |
| 8 | `crapi-unauth` (`:18888/`) | `scan-p18-5d91efe1` | Unauth, `--check-exposures` | 24 | 10 | 10 `SECURITY_MISCONFIGURATION`; **8/8 SPA-shell exposure probes `ABSENT`** (eliminates all 6 Phase 14 SPA false positives) | 0 | 39 | 38 | `FRONTIER_EXHAUSTED` |
| 9 | `crapi-auth` (`:18888/`) | `scan-p18-9bcb6d11` | Auth (`crapi-a`), `--check-exposures` | 24 | 10 | 10 `SECURITY_MISCONFIGURATION`; **8/8 SPA-shell exposure probes `ABSENT`** | 0 | 39 | 38 | `FRONTIER_EXHAUSTED` |
| 10 | `cmdi-fixture-vuln` (`:19099/cmd?host=127.0.0.1`) | `scan-p18-1d225fce` | `--enable-lab-fixtures --seed-param host=127.0.0.1` | 6 | 2 | **1 `COMMAND_INJECTION` (`CONFIRMED` real Alpine shell `printf` split-nonce 2/2 rounds)** + 1 `SECURITY_MISCONFIGURATION` | 1 | 5 | 10 | `FRONTIER_EXHAUSTED` |
| 11 | `cmdi-fixture-safe` (`:19099/safe?host=127.0.0.1`) | `scan-p18-dfdd5293` | `--enable-lab-fixtures --seed-param host=127.0.0.1` | 6 | 1 | 1 `SECURITY_MISCONFIGURATION`; **`COMMAND_INJECTION: ABSENT`** (reflection-only HTML-escaped negative control) | 1 | 5 | 6 | `FRONTIER_EXHAUSTED` |

### Additional Verified Artifact Runs
- **CMDi CLI retest (`retest-p18cmdi01` on `artifacts/phase18/cmdi-vuln.sqlite`):** `present=2, fixed=0, reopened=0, uncertain=0` (both `SECURITY_MISCONFIGURATION` and `COMMAND_INJECTION` remained `OPEN`/`PRESENT` against live `ailook-cmdi-fixture` `/cmd`).
- **CMDi positive proof digests:** `scan-p18-1d225fce` (`cmdi-fixture-vuln.json`): `proof_sha256=c3e2d1486b69a6e1e26e920fd9a68e9ee58d04324942c197b1d3a4d2796da6bf` (`CONFIRMED COMMAND_INJECTION (QUERY, semicolon): split-nonce printf canary executed across 2/2 interleaved rounds without reflection.`); earlier `cmdi-vuln.json`: `proof_sha256=3cdda49569601b5f7ace57a26b21e669416b49878c53b4b0a6ee591ac42305d9`.
- **Fresh CMDi negative control (`cmdi-safe-fresh01.json`):** `COMMAND_INJECTION:ABSENT`, only `SECURITY_MISCONFIGURATION` present.
- **WAF URI path differential (`lab/waf/crs-setup.override.conf` rule `990103`):** Added `SecRule REQUEST_URI "@contains AILOOK_CRS_PATH_CANARY_930110" "id:990103,phase:1,deny,status:403,..."` (existing `990102` and CRS untouched); verified HTTP `200` direct vs HTTP `403` through WAF proxy.
- **Outputs validated:** JSON, CSV, and SARIF 2.1.0 generated for every target in `artifacts/phase18/`.

---

## 2. Execution Modality Classification

| Modality | Scope / Evidence |
|---|---|
| **Live Docker E2E (12 healthy containers)** | All 11 runs above + `retest-p18cmdi01` + WAF rule `990103` HTTP `200`/`403` differential |
| **External governed Docker tools (observations only)** | Nuclei `v3.11.1` (`nuclei-juice-direct.json`, `nuclei-juice-waf.json` — found `/api-docs/swagger.json` and `/metrics`); Trivy `0.77.0` (`trivy-juice-shop.json` — 303 HIGH+CRITICAL image CVEs, not Adapter 2 web findings) |
| **Manual deterministic multi-account A/B tests** | `lab/phase18_bola_tests.py` → `artifacts/phase18/bola-results.json` (crAPI mechanic-report BOLA, `same_resource_id=true`/`owner_fields_equal=true`, unauthenticated `receive_report` persisted `resource_id=10`, mutation negative controls `405`, dashboard isolation `PASS`) |
| **Real headless Chromium (`1.65.2` / `chromium-1255`)** | Isolated Phase 6 XSS verification & Phase 13 multi-target benchmark (`28 passed` incl. full Phase 13 file) |
| **In-process loopback HTTP & unit tests** | Phases 0–20 suite (`tests/` — see `docs/phase18-audit.md` for final verified run result) |
| **Live external AI providers** | Not configured in this environment (mock `ModelRouter` only) |
