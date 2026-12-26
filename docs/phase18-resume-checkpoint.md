# Phase 18 — Resume Checkpoint

Timestamp: 2026-12-26 16:34 local (Windows 11; Docker Engine verified healthy). Execution resumed from the exact existing machine state — no project reset and no destructive Docker action.

## Git / branch
- Active branch: `phase20/verification-and-e2e-closure`
- HEAD: `cc69a48` (`Merge pull request #18 from hamzawy-s/phase19/linux-tool-integration`) — Branch 3 branch head is not ahead of main; it contains no commits/PR merge before this checkpoint.
- `main` at local: `cc69a48` before any Branch 3 commit.
- No staged changes.
- Unstaged tracked diffs: `.gitignore` (+1), `lab/docker-compose.yml` (+29), `lab/lab-scope.json` (+2/-1), `lab/waf/crs-setup.override.conf` (+7).
- Untracked Phase 18 work: `lab/cmdi-fixture/`, `lab/run-phase18-e2e.ps1`, docs `phase18-architecture-changes.md`, `phase18-authenticated-testing.md`, `phase18-vulnerability-coverage.md`. `report_candidate-identity.json` remains protected/untracked.
- Existing historical artifacts in `artifacts/` are untracked and preserved.

## Docker checkpoint
- All 12 lab containers in `ps -a`: every core/crAPI service plus `ailook-cmdi-fixture` Up (11 app/crAPI/core + cmdi fixture); health: all core plus CMDi healthy.
- CMDi fixture: image `lab-cmdi-fixture`, read-only rootfs=true, host binding `127.0.0.1:19099->8000/tcp`, memory 128 MiB, cpus 0.5, pids limit 64, no Docker socket/privileged/host mounts, internal network attached alongside loopback.
- Networks: `lab_ailook_lab_loopback` bridge; `lab_ailook_lab_internal` bridge `Internal=True`.
- Port sweep not rerun (snapshot existed from prior host verification); this checkpoint did not weaken bindings.

## Process checkpoint
- No duplicate CMDi run was started during resume inspection.
- The original PowerShell process PID 26012 and Python assess process PIDs 24188/36592 (the same `/safe` run) were observed still existing at inspection time. The `/cmd` run was already complete; `/safe` PID remains.
- No unrelated phase18 Python test process was observed.

## CMDi artifacts at resume
- Positive run completed (not a duplicate): `artifacts/phase18/cmdi-vuln.{json,csv,sarif.json,sqlite}` exist.
- `/cmd` JSON summary: 2 findings — `SECURITY_MISCONFIGURATION` and `COMMAND_INJECTION`; 1 candidate, 1 verification report, 2 generic verifier reports, 6 coverage records, evidence count 7.
- Command Injection evidence: `CONFIRMED ... split-nonce printf canary ... executed across 2/2 interleaved rounds without reflection`, `rounds=2`, stable proof sha256 `3cdda49569601b5f7ace57a26b21e669416b49878c53b4b0a6ee591ac42305d9`.
- `/safe` run is still in progress or may be stalled; no `cmdi-safe` JSON/CSV/SARIF artifacts existed at checkpoint. Do not start a duplicate.

## Completed before resume
- PR #17/#18 merged; main is cc69a48.
- WAF URI rule 990103 changed and verified direct/WAF canary 200/403.
- Nuclei integration, exposure signature fix, tool inventory/comparison drafts, session/auth account work, crAPI BOLA evidence, and positive CMDi assessment.
- Phase 18 E2E runner script created.

## Pending from exact state
1. Monitor the existing `/safe` process to completion; read its output/evidence.
2. Validate whether `/cmd` / `/safe` JSON/CSV/SARIF lifecycle/statuses are complete and test no false positive on `/safe`.
3. Strengthen crAPI BOLA object ownership + persistence; no status-only conclusion.
4. Run real authenticated/unauthenticated phase18 assessments.
5. Run full regressions/focused tests, controlled load; then update docs, commit/PR/merge Branch 3.

## Exact next action
Monitor PID 26012/24188/36592 and inspect `artifacts/phase18/cmdi-safe.*` after completion. Do not duplicate the process.