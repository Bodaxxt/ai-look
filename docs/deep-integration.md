# Deep Integration — One Data Flow

Status: local integration branch `integration/hamza-main-plus-abdallah-ai`.
Nothing in this document claims a GitHub push/merge; integration is local
until the team reviews and pushes it.

## Data flow

```text
Authorized scope + budget + approval (fail closed)
        |
        +-- DAST: assess / mission / retest / authz / HAR / Nuclei (Hamza)
        +-- Discovery: bounded crawler + forms (Abdallah)
        |        -> AssetInventory + ExplorationLedger + app-state graph (Hamza)
        +-- Adapter 1: offline Python SAST + local-advisory SCA (Abdallah)
        |        -> governed tools code.sast / code.sca (OPERATOR_REQUIRED)
        |
Deterministic verification  == ONLY authority for
status / severity / CWE / CVSS / fingerprint
        |
FindingsPipeline.process  (single choke point, core_engine.py)
        |
Unified advisory enrichment (enrichment.py), PRESENT findings only:
  1. Classical ML triage: class/CWE top-k, FP risk, bounded priority adj.
  2. Authoritative lookup (cache-only by default): CWE/CVE/KEV/EPSS/OSV
     for identifiers already on the finding — never ML-suggested IDs,
     never identifiers mined from untrusted evidence.
  3. ML-guided hybrid RAG: citations with source/license/injection flags.
  4. Prompt-injection flags on evidence; evidence stays untrusted data.
        |
SQLite lifecycle (enrichment JSON persisted) + ledger + coverage
        |
Planner / specialists / critic  <- sanitized planner_context
  (no raw evidence, no secrets; agents propose only,
   ToolRegistry + scope/budget/approval policy gate decides)
        |
Reports: JSON / CSV / SARIF 2.1.0 / HTML + Arabic/English
deterministic or validated-LLM report (citation allowlist,
authoritative invariance, deterministic fallback)
        |
FastAPI (api/) + React dashboard (website/): ML class/confidence/top-k,
RAG citations, lookup facts, priority reasons, AI stack, knowledge
status/update/rollback, report generation, unified benchmark.
```

## Invariants

1. Deterministic verification decides status/severity/CWE/CVSS.
2. ML/LLM/agents are advisory: no delete, confirm, promote, or reclassify.
   ML priority adjustment is bounded to [-5, +5]; confirmed findings are
   never demoted. Candidates keep `promotion:
   deterministic_verification_only`.
3. Scope/budget/approval fail closed before network access. Code tools
   read a local path only and require operator approval; the API code-scan
   endpoint additionally confines paths to the workspace.
4. Evidence and retrieved text are untrusted; prompt-injection flags are
   recorded and content is passed to models only as marked data.
5. The LLM has no tools and cannot change authoritative fields; invalid
   output falls back to the deterministic report.
6. Coverage is explicit: SKIPPED/BLOCKED/INCONCLUSIVE are never "safe".
7. Secrets come from environment/vault only. `ai.enabled=false` by
   default; LLM use is explicit opt-in (`--use-llm` / report toggle).
8. Enrichment lookup defaults to cache-only (offline). Live authoritative
   lookup requires `--enrich-network` / `enrichment.lookup: network`.
   `--no-enrich` disables enrichment on scan/assess/mission/retest/
   scan-code paths.

## How to run

```powershell
# Status of ML model, RAG, knowledge updater, LLM profiles (no secrets)
.venv\Scripts\python.exe main.py enrichment-status

# Unified lab-fixture benchmark (deterministic vs +ML vs +ML/RAG vs
# +LLM deterministic mock; rules vs single vs multi-agent, same budget)
.venv\Scripts\python.exe main.py unified-benchmark

# Code scan with enrichment (offline SAST/SCA)
.venv\Scripts\python.exe main.py scan-code tests\fixtures\code_lab `
  --advisory-db tests\fixtures\code_lab\advisories.json

# DAST assessment including Adapter-1 code findings in the same lifecycle
.venv\Scripts\python.exe main.py assess --scope-file scope.json `
  --target http://127.0.0.1:13000/ --project-id lab-demo `
  --code-path tests\fixtures\code_lab `
  --advisory-db tests\fixtures\code_lab\advisories.json --allow-private-ips

# Optional: register+test+enable a real LLM profile in the model router
.venv\Scripts\python.exe main.py assess ... --llm-profile groq-qwen

# Arabic deterministic report; add --use-llm for validated Groq Qwen
.venv\Scripts\python.exe main.py pipeline-report --input findings.json `
  --ml --language ar
```

API additions (loopback FastAPI, CSRF header required for mutations):

- `GET  /api/v1/findings/{id}/enrichment`
- `POST /api/v1/code-scan` (workspace-confined path)
- `GET  /api/v1/ai/stack`
- `GET  /api/v1/ai/knowledge/status`
- `POST /api/v1/ai/knowledge/update` / `POST /api/v1/ai/knowledge/rollback`
- `POST /api/v1/reports/generate` (en/ar, technical/executive, LLM opt-in)
- `POST /api/v1/benchmarks/run-unified`
- `GET  /api/v1/reports/export/{project}?format=json|csv|sarif|html`

## Real vs mock — honest matrix

| Capability | State |
|---|---|
| Classical ML triage (merged corpus, 389,643 labeled records) | Real shipped JSON model; held-out finding-text accuracy 0.807 / macro-F1 0.713; source-held-out much weaker; FP model experimental/synthetic |
| Hybrid RAG + citations | Real local index (seed docs + knowledge updates); small project benchmark, not general semantic-search proof |
| Authoritative lookup + knowledge updater | Real (NVD/CWE/KEV/EPSS/OSV), cache-only by default in enrichment; updater atomic publish/rollback |
| Groq Qwen LLM profile | Real profile, live-proven in Sprint 5.2 (Arabic/English, injection-resistant); opt-in, Preview model, free-tier limits; report quality still generic/template-like |
| Model router / provider manager / specialists / critic | Real framework (Hamza); specialist/critic live multi-model runs not yet measured against rules/single-agent with real models |
| Adapter 1 SAST/SCA | Real offline Python SAST + local-advisory SCA; no multi-language/cross-file taint, no live SCA feed in code scan |
| QLoRA fine-tuning | Preparation only — no training run, no fine-tuned model |
| Unified benchmark | 8 labelled lab fixtures; advisory-plumbing evidence, LLM leg is a deterministic mock; not a scanner detection claim |
| Phase 25 benchmark | Scripted reference harness for metric formulas; external platforms UNAVAILABLE |

## Known limitations

- No `LICENSE` file; team ownership/licensing must be decided before
  public/commercial release. Raw training data stays private/local and
  must not be published before source license/attribution review.
- Frontend dependencies: see final integration report for the current
  `npm audit` result; breaking upgrades were not forced.
- Mission candidates in the dashboard depend on the mission snapshot
  carrying candidates; confirmed mission findings carry full enrichment.
- Knowledge updater publishes from seed/project docs + feed documents;
  a separate private corpus index needs backup/base-config before an
  update publishes over it.

## Jira-ready summary (paste manually; Jira was not modified)

- VIX-35 AI interpretation layer: DONE locally — unified enrichment
  (ML triage + authoritative lookup + ML-guided RAG citations +
  injection flags) on every DAST/SAST/SCA finding path, validated
  Arabic/English reports with deterministic fallback, dashboard panels.
  Deterministic verification remains the only authority.
- VIX-36 OffsecCyber dataset / fine-tuning prep: dataset merged into a
  389,643-record labeled corpus (OffsecCyber + pwn-scenarios + NVD +
  weak Fenrir; Trendyol 0 unique), classical ML shipped and integrated;
  QLoRA training itself NOT done yet (prep only).
- Hamza Phases 7–25 + web platform: merged with Abdallah Sprints
  1.1–5.2 and deep-integrated (Adapter 1 real SAST/SCA as governed
  tools, crawler→asset graph, planner advisory context, Groq profile
  in model router, API/dashboard/reports/benchmark wiring).
- Remaining: QLoRA experiment, real-model multi-agent comparison,
  LICENSE decision, frontend dependency vulnerabilities, GitHub push
  after team review.
