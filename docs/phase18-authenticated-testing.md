# Phase 18 — Authenticated Testing (actual results)

Date: 2026-12-26. Modality: real Docker lab containers + governed AI Look session support + deterministic manual authorization tests. Synthetic accounts only; no personal credentials; no tokens/passwords in this document (generated credentials live in gitignored `lab/.env.lab-creds`, sessions in gitignored `artifacts/phase18/sessions/*.session.json`).

## Governed authenticated assess support (implemented)
`main.py assess/retest --session-file <file> [--session-identity <id>]` loads a local JSON session (`identity_id`, `role`, `headers`) into the existing `SessionVault` restricted to the target origin, and wraps the canonical `RequestEngine` so every adapter/planner request still passes scope, DNS pinning, TLS, redirect, and BudgetManager enforcement unchanged. Session headers are merged only when the vault releases them (ACTIVE identity + authorized URL + matching origin); per-request adapter headers win. Raw values are registered for redaction and never logged. Unit tests: `tests/test_phase18_session_cli.py` (5 passed, incl. cross-origin withholding). Smoke proof: authenticated Juice Shop assess completed (`scan-p18smoke01`, exit 0).

Account provisioning: `lab/phase18_setup_accounts.py` (idempotent; generates synthetic credentials into the gitignored env file on first run). Verified live sessions:

| App | Identity | Registration/login path (documented app functionality) | Session verification |
|---|---|---|---|
| Juice Shop | juice-a, juice-b | `POST /api/Users` (v17 registration; `/rest/user/registration` no longer exists) + `POST /rest/user/login` | `GET /rest/user/whoami` HTTP 200 with Bearer token |
| WebGoat | webgoat-a | Form `POST /WebGoat/register.mvc` (fields username/password/**matchingPassword**/agree; password policy **6–10 chars**, discovered from validation errors) + form login | `GET /WebGoat/start.mvc` HTTP 200 with JSESSIONID |
| DVWA | dvwa-admin | Token flow: `GET /login.php` → parse `user_token` → `POST` admin/password (app default, reset via `/setup.php` `create_db`+token if DB uninitialized); security level set to **low** via `POST /security.php` with token | `GET /index.php` 200; session cookie contains `security=low` |
| crAPI | crapi-a, crapi-b | `POST /identity/api/auth/signup` (unique phone per user — diagnosed from 403) + `/identity/api/auth/login` | Login 200 with JWT; `GET /identity/api/v2/user/dashboard` returns each identity separately (isolation control PASS) |

## crAPI authorization tests (deterministic, `lab/phase18_bola_tests.py`)
Evidence file: `artifacts/phase18/bola-results.json` (statuses/markers only). Expected = secure behavior; FAIL = actual violates expectation.

| Test | Actor | Expected | Actual | Verdict |
|---|---|---|---|---|
| dashboard_identity_isolation | A/B | each sees only self (200) | 200/200, distinct identities | PASS |
| A_creates_mechanic_report | A | 200 | 200 (report created, marker found) | PASS |
| B_reads_A_mechanic_report_BOLA | B (unrelated user) | 403/401 denied | **200, marker found** — full report readable by any authenticated user by sequential `report_id` | **FAIL — BOLA confirmed** |
| A_vs_B_object_identity_and_owner | A/B | different owner object | **200**, `same_resource_id=true`, `owner_fields_equal=true` | **FAIL — ownership check absent** |
| anon_reads_mechanic_report | anonymous | 401 | 401 | PASS |
| anon_creates_mechanic_report_BFLA | anonymous | 401 denied | **200 created** — `GET /workshop/api/mechanic/receive_report?mechanic_code=…&vin=…&problem_details=…` creates a report with no token at all (mechanic_code is public from the mechanic directory) | **FAIL — broken function-level authorization confirmed** |
| anon_report_persisted_with_id | anonymous | not persisted | **200**, persisted with `resource_id=10` | **FAIL — unauthenticated write persisted** |
| B_mutation_{PUT,PATCH,DELETE}_report | B | 403 | 405 (method not allowed) | PASS (negative control) |
| anonymous_mutation_{PUT,PATCH,DELETE}_report | anonymous | 403 | 405 (method not allowed) | PASS (negative control) |
| B_comments_A_public_post_authorized | B | 200 (community feature) | 200 | PASS (control) |

Supporting observations (same session): B also read a pre-existing seeded report (id 4) with 200; anonymous reads are 401, so the boundary failure is *any-authenticated-user*, not unauthenticated disclosure. Posts have no edit/delete routes in rc8 (405 even for owner) — not a BOLA surface. Vehicle add/get routes returned 404 in rc8 from every probed prefix (frontend-constant/backend version skew; `/api/v2/vehicle/vehicles` HTTP 200 is the SPA index fallback, not an API response — verified by content-type/body). Workshop initially 500'd (`relation "mechanic" does not exist`): its migrations raced identity table creation at first boot; recreating `crapi-workshop` after identity tables existed completed migrations, and Compose now orders workshop after identity-healthy.

These are manual deterministic lab tests, reported as such. They are **not** AI Look Findings: AI Look's `authz.matrix` still requires explicit `AuthzEndpointSpec` entries (unchanged), and no finding was promoted from these probes by the pipeline.

## Per-application authenticated coverage (from Phase 18 E2E runs)
See `phase18-e2e-results.md` for the full authenticated/unauthenticated assess matrix with scan IDs and request counts. Coverage rules applied: tests mapped only to features each app actually exposes (Juice `/rest/products/search?q=` SQLi seed; DVWA `/vulnerabilities/sqli/?id=` at security level low; WebGoat authenticated lesson surface via `start.mvc` crawl; crAPI authenticated SPA + identity dashboard surface). Features not exercised are recorded as inconclusive-by-prerequisite, never as safe.
