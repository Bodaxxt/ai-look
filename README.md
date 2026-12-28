<div align="center">

# AI Look

### An AI-Augmented, Lifecycle-Wide Web Application Security Assessment Platform

![Phases 0–25 accepted](https://img.shields.io/badge/Phases%200%E2%80%9325-Accepted-691A26)
![Python 3.10](https://img.shields.io/badge/Python-3.10-36454F?logo=python&logoColor=white)
[![GitHub stars](https://img.shields.io/github/stars/hamzawy-s/ai-look?style=flat&color=691A26)](https://github.com/hamzawy-s/ai-look/stargazers)

AI Look combines deterministic security checks with structured evidence, finding lifecycle management, coverage tracking, reporting, and AI-assisted explanation. Security evidence remains authoritative: AI can help explain findings and remediation, but does not independently confirm vulnerabilities or change technical findings.

[Architecture](#architecture) · [Workflow](#assessment-workflow) · [Capabilities](#implemented-capabilities) · [Setup](#installation) · [Testing](#testing) · [Limitations](#current-limitations)

</div>

---

## ▶ Try it — Team Leader Trial

- **Live GPU demo (Hugging Face ZeroGPU, no setup):** https://abdallah-8-ai-look-qlora-explainer.hf.space/ — Space: https://huggingface.co/spaces/abdallah-8/ai-look-qlora-explainer (public Gradio, Running on ZERO; visitor GPU quota ~5 min/day free; demo endpoint, not permanent production serving)
- **Fine-tuned QLoRA explainer in one click (Colab, free T4):** https://colab.research.google.com/github/Bodaxxt/ai-look/blob/main/notebooks/try_ai_look_qlora.ipynb
- **Adapter download (GitHub Release):** https://github.com/Bodaxxt/ai-look/releases/tag/qlora-v4 — or use `models/qlora-adapter-v4/` in this repo.
- **Full Fine-Tuning explainer (COMPLETED, opt-in):** https://github.com/Bodaxxt/ai-look/releases/tag/full-ft-v1 — `python scripts/download_full_ft.py` downloads + hash-verifies the 3.1GB weights; serve via vLLM and set `AI_LOOK_FULLFT_BASE_URL`. On 124 real findings FullFT+RAG beat QLoRA+RAG on authoritative_ok (1.000 vs 0.976), injection (1.000 vs 0.774) and citations (P/R 0.613/0.766 vs 0.367/0.669); QLoRA keeps higher remediation (0.633 vs 0.593) and a 74MB adapter. Default chain stays QLoRA Space until FullFT single-request latency + CWE filter are measured.
- **Full trial guide (English + Arabic):** [docs/TEAM_LEADER_TRIAL.md](docs/TEAM_LEADER_TRIAL.md)
- **AI system report (PDF):** [docs/ai-system-report/AI-Look-AI-System-Report.pdf](docs/ai-system-report/AI-Look-AI-System-Report.pdf)

```bash
python scripts/try_qlora.py --download --batch 3   # QLoRA demo (GPU recommended)
bash scripts/run_trial.sh                          # full system: API :8420 + UI :5173
```

## Overview

Security assessment tools often blur the distinction between a suspicious response and a verified vulnerability. AI Look keeps those stages separate. Authorized adapters execute bounded checks, retain request and response evidence, and report unverified observations as candidates. Only confirmed Core Findings enter the finding lifecycle and its AI analysis path.

The repository contains a shared Core Engine, scope and HTTP request controls, independent adapter families, assessment orchestration, persistent autonomous missions, passive browser/HAR application state intelligence, declarative multi-identity authorization intelligence, multi-model specialist orchestration, competitive evaluation benchmarking, coverage collection, and JSON/CSV/SARIF 2.1.0 exporters. `main.py` is the unified entry point: zero-arg Core initialization, Abdallah Sprint 1.1-5.2 commands (`scan`, `sast`/`sca`/`scan-code`, ML, RAG, knowledge, LLM, reports, local JSON API), and Hamza Phase 17+ scope-required `assess`, `retest`, and `mission` (`run`/`resume`/`status`) commands. The integrated tree also contains offline Python SAST, offline SCA, classical-ML triage, hybrid RAG, authoritative knowledge lookup/update, and the FastAPI/React web platform.

## Core engineering principles

- **Deterministic evidence:** adapter observations, response data, and lifecycle rules drive security conclusions.
- **AI assistance:** AI supports explanation and remediation for eligible findings; it is not a verification engine.
- **Explicit authorization:** scope checks fail closed before network access.
- **Shared execution controls:** implemented HTTP detectors use one adapter request path, a shared per-scan `BudgetManager`, and the Phase 3 `RequestEngine`.
- **Candidate separation:** candidates remain distinct from confirmed Core Findings, persistence, and confirmed-finding AI tasks.
- **Stable identity and coverage:** fingerprints support lifecycle tracking; coverage preserves present, absent, blocked, error, skipped, and inconclusive outcomes.
- **Evidence hygiene:** sensitive request and response material is redacted before it is retained or reported.

## Architecture

```mermaid
flowchart TD
    A[Authorized target and scan context] --> B[Security adapters]
    B --> C[Base adapter execute_request]
    C --> D{Scope Engine}
    D -->|authorized| E[Shared per-scan BudgetManager and concurrency gate]
    D -->|rejected| X[Skipped outcome; no request]
    E --> F[Phase 3 RequestEngine]
    F --> G[SQLi, XSS, WAF, and other adapter results]
    G --> H[AdapterScanResult]
    H --> I[AssessmentOrchestrator]
    I --> J[CoverageCollector]
    I --> S[AssetInventory and ExplorationLedger]
    I --> K{Result type}
    K -->|DetectionCandidate| L[Candidate assessment report]
    K -->|Confirmed Core Finding| M[Existing FindingsPipeline]
    M --> N[Finding lifecycle and persistence]
    M --> O[Eligible AI explanation and remediation]
    J --> P[Assessment report]
    S --> P
    L --> P
    N --> P
    O --> P
```

For a multi-adapter scan, create one `BudgetManager` and inject the same instance into each detector. The request engine performs its own scope, DNS, pinning, redirect, response-size, and transport controls.

## Assessment workflow

1. The caller supplies an authorized target, scan identity, scope, and request engine.
2. Scope validation checks each request before the adapter can reserve budget or send it.
3. Adapters execute through `BaseVulnerabilityAdapter.execute_request`, using the scan’s shared budget and concurrency gate.
4. The Phase 3 Request Engine performs controlled HTTP transport and returns structured response metadata.
5. Adapters produce findings only where evidence supports confirmation; otherwise, they return typed candidates or non-present test outcomes.
6. Evidence retains request context, response metadata, and redacted snippets.
7. `AssessmentOrchestrator` records deduplicated coverage through `CoverageCollector`.
8. Only confirmed Core Findings enter `FindingsPipeline`, persistence, lifecycle handling, and eligible AI analysis. Candidates remain separate.
9. `Reporter` exports findings, candidate evidence and verification requirements, and per-test coverage records.

## Implemented capabilities

| Area | Current behavior |
|---|---|
| Core lifecycle | Stable fingerprints, persistence, lifecycle handling, coverage-aware processing, and status-gated AI tasks. |
| Scope and request handling | Strict URL and host checks, explicit scope enforcement, DNS validation and IP pinning, controlled redirects, credential stripping across origins, bounded responses, and transport metadata. |
| SQL Injection | The explicit Phase 5 workflow uses repeated baseline and read-only `AND` TRUE/FALSE controls; it does not call the legacy quote-breakout, `OR`, timing, or UNION probes. Candidates go through a separate repeated verifier, and only a matching **VERIFIED** report can promote one. |
| Cross-Site Scripting | The explicit Phase 6 `AssessmentOrchestrator.assess_xss()` workflow screens GET query inputs with an inert marker and verifies supported HTML body reflections in isolated Chromium. Only exact browser proof can promote a matching candidate. Legacy scans and unsupported contexts remain candidate-only. |
| WAF | Harmless baseline, query-marker, and header-marker probes can produce an informational vendor observation. An HTTP status alone is insufficient. |
| Backend fingerprinting | Passive signals from explicit response headers; no active fingerprinting requests. |
| Orchestration and reporting | Deduplicated coverage, confirmed-finding lifecycle integration, and separate candidate reporting. |
| SAST | Offline Python AST analysis with bounded intra-file taint tracking for SQL/command/code injection, unsafe deserialization, hardcoded secrets, path traversal, SSRF, and weak hashes. Target code is never executed. |
| SCA | Offline inventory of Python/npm manifests matched against a local JSON advisory database through a provider interface. No live OSV/NVD lookup is performed. |
| Classical ML triage | Optional advisory TF-IDF classifier for vulnerability class/CWE suggestions, experimental false-positive risk, and bounded priority adjustment. ML never confirms/discards findings or changes authoritative fields. |
| Knowledge lookup | Direct NVD CVE, MITRE CWE, CISA KEV, FIRST EPSS, and OSV lookup with cache TTL, provenance, offline/stale fallback, and rate-limit handling. |
| Hybrid RAG | Local BM25 + TF-IDF vector + reciprocal-rank fusion + reranking over seed remediation summaries, project docs, and explicitly licensed private corpus records. Results are cited and treated as untrusted. |
| ML-guided RAG + knowledge updates | Authoritative finding fields and sanitized evidence outrank confidence-weighted ML suggestions in multi-query retrieval. Official NVD/KEV/EPSS/OSV/CWE feeds update the local index incrementally with quarantine, validation, atomic publish, and rollback. |
| Reports and API | Deterministic Arabic/English technical/executive reports, optional replaceable OpenAI-compatible LLM behind a strict validator, a local JSON API (`main.py serve`), and the FastAPI + React web platform under `api/` + `website/`. |
| Asset Intelligence & Surface Discovery | Phase 7 `AssetInventory` (10 canonical SHA-256 asset types, fail-closed `ScopeEngine` classification, typed relationships), zero-network `PassiveAssetExtractor`, and bounded `TargetSurfaceDiscoveryAdapter` (`MAX_DISCOVERY_REQUESTS = 16`) routed through `execute_request()`. |
| Exploration & Hypothesis Ledger | Phase 7 `ExplorationLedger` (`GOAL`, `INTENT`, `HYPOTHESIS`, `OBSERVATION`, `EVIDENCE`, `CANDIDATE`, `FINDING_REF`), 128-bit `claim_token` CAS fencing, anti-loop close/reopen rules, deterministic proof gates, `UntrustedDataEnvelope`, and `aiosqlite` `AssessmentLedgerStore` with SHA-256 integrity checks. |
| Command Injection | First-class Phase 16 `COMMAND_INJECTION` (`CWE-78`) chain (`cmd.py`, `cmd_verification.py`, `assess_cmdi`) hard-gated to loopback + `allow_lab_cmdi=True` + `LAB_FIXTURE` scope, using split-nonce `printf` canaries across 2 interleaved rounds (6 bounded exchanges). |
| SSRF, LFI, Path Traversal | Loopback-only, fixture-gated deterministic verifiers (`lab.ssrf`, `lab.lfi`, `lab.path_traversal`) using owned callback listeners and disposable sentinel files; OS paths and metadata endpoints blocked. |
| Autonomous Pipeline & Retest | Phase 17–19 `Adapter2PipelineRunner` registers the governed tools (including Adapter-1 `code.sast`/`code.sca`, `OPERATOR_REQUIRED`) in `ToolRegistry` (including `OPERATOR_REQUIRED` `external.nuclei.observe`) wired through `AutonomousPlanner`, `WorkerCoordinator`, `AssessmentOrchestrator`, `--session-file` / `--session-identity` / `--authz-specs` / `--ai-config`, and `build_default_retest_runners()` (26 finding types incl. BOLA/BFLA/BROKEN_AUTH) via `main.py assess` and `main.py retest`. |
| Mission Controller (Phase 21) | `MissionController` / `MissionStore` (SQLite WAL, `PRAGMA foreign_keys=ON`): explicit state transitions, DAG `MissionTask`s with DFS cycle detection & SHA-256 idempotency, 128-bit CAS fencing tokens, checkpoints, scope-drift guard, crash recovery, and `MissionDashboardReadModel` UI contract. |
| Browser & App Intelligence (Phase 22) | Strictly passive `GovernedTrafficRecorder` (HAR + Playwright events, pre-persistence secret redaction), SQLite `ApplicationStateGraph` (`{id}` API template normalization, visibility classification), and `DiscoveryIntelligenceAnalyzer`. |
| Multi-Identity Authz (Phase 23) | `DeclarativeAuthzSpec` (`extra="forbid"`) + `AuthzIntelligenceVerifier` (2-round object/owner proof, anti-status-only & SPA fallback guards) wired into `authz.matrix`, `retest.py`, and CLI `--authz-specs`. |
| Multi-Model Orchestration (Phase 24) | `MultiAgentOrchestrator` (7 strict-schema specialist roles, distinct Critic model, bounded schema-repair retry, `ModelPerformanceRegistry`, `FrontierModelReadinessRegistry`, `authoritative_security_decision=False` enforced in code). |
| Competitive Benchmarking (Phase 25) | `ailook-eval-v1` dataset (12 scenarios, modality-separated), Modes A–E (`MODE_E_EXTERNAL_PLATFORM` honestly `UNAVAILABLE`), 14 denominator-documented metrics, and repeated-trial `BenchmarkRunner`. |
| Exposure Validation | Phase 19/20 `ExposureAssessor` requires per-category content signatures (JSON OpenAPI/Swagger, Swagger UI bundle, `KEY=VALUE`, Prometheus/JSON debug, non-HTML backup/repo) and rejects SPA fallback shells (Juice Shop / crAPI). |
| Orchestration and reporting | Deduplicated coverage, confirmed-finding lifecycle integration, asset/ledger snapshots, and separate candidate reporting. |

## Project progress

| Phase | Description | Status |
|---|---|---|
| Phase 0 | Core lifecycle corrections | **Accepted** |
| Phase 1 | Adapter contract and coverage | **Accepted** |
| Phase 2 | Scope engine | **Accepted** |
| Phase 3 | Request engine | **Accepted** |
| Phase 4 | Unified execution and orchestration | **Accepted** |
| Phase 5 | Safe SQLi verification and confidence validation | **Accepted** |
| Phase 6 | Safe reflected XSS verification and browser execution proof | **Accepted** |
| Phase 7 | Assessment session, asset intelligence & persistent exploration ledger | **Accepted** (PR #6, `0dd33d4`) |
| Phase 8 | Shared model-agnostic provider manager, encrypted secrets, router & fine-tune prep | **Accepted** (PR #7, `c1f7364`) |
| Phase 9 | Declarative tool registry, approval gates, bounded planner & specialist workers | **Accepted** (PR #8, `acd23f4`) |
| Phase 10 | Scope authorization policy, encrypted session vault & multi-role authz matrix | **Accepted** (PR #9, `49d0612`) |
| Phase 11 | Generalized verifier, expanded checks, WAF comparative & exposure assessors | **Accepted** (PR #10, `d3963be`) |
| Phase 12 | Deterministic retest engine & optional Adapter 1 source-hint bridge | **Accepted** (PR #11, `0f58c28`) |
| Phase 13 | Unified CLI, `main.py` fix, SARIF 2.1.0 export, lab manifests & Level 3 benchmarks | **Accepted** (PR #12, `cdd51d3`) |
| Phase 14 | Host environment audit, Docker Compose isolation repair, lab scope & E2E scripts | **Accepted** (PR #13, `7fb1e4b`) |
| Phase 15 | Canonical taxonomy, `OPEN_REDIRECT`, `GRAPHQL_AUTHORIZATION_WEAKNESS`, `PATH_TRAVERSAL` & coverage matrix | **Accepted** (PR #14, `4374c47`) |
| Phase 16 | First-class safe loopback `COMMAND_INJECTION` verification chain | **Accepted** (PR #15, `b701b78`) |
| Phase 17 | Unified 24-tool CLI pipeline runner, planner expansion & real retest runner wiring | **Accepted** (PR #16, `39f5d43`) |
| Phase 18 | Governed authenticated CLI sessions (`--session-file`) & crAPI multi-account A/B tests | **Accepted** (PR #17, `85f1934`) |
| Phase 19 | Governed Nuclei `v3.11.1` adapter (25 tools), tool inventory & SPA exposure signature fix | **Accepted** (PR #18, `cc69a48`) |
| Phase 20 | Real-shell CMDi Docker fixture, WAF rule `990103`, 11 Docker E2E runs & Windows test harness | **Accepted** (PR #19, `3c43688`) |
| Phase 21 | Autonomous Mission Controller, persistent task DAG, CAS leases, crash recovery & UI read model | **Accepted** (PR #20, `bdd944e`) |
| Phase 22 | Passive browser/HAR traffic intelligence, redaction & `ApplicationStateGraph` | **Accepted** (PR #21, `4401864`) |
| Phase 23 | Declarative multi-identity authorization intelligence, `authz.matrix` & retest wiring | **Accepted** (PR #22, `74134c3`) |
| Phase 24 | Frontier multi-model specialist orchestration, independent critic & readiness registry | **Accepted** (PR #23, `97b3d23`) |
| Phase 25 | Competitive evaluation dataset (`ailook-eval-v1`), 14 metrics, Modes A–E & docs reconciliation | **Implemented & verified** (`phase25/competitive-evaluation`, PR #24) |

Phase 4–7 audits and unified architecture blueprints live under `docs/`:
- [`docs/phase4-audit.md`](docs/phase4-audit.md), [`docs/phase5-audit.md`](docs/phase5-audit.md), [`docs/phase6-audit.md`](docs/phase6-audit.md), [`docs/phase7-audit.md`](docs/phase7-audit.md)
- [`docs/adapter2-current-state-audit.md`](docs/adapter2-current-state-audit.md)
- [`docs/adapter2-reference-repositories.md`](docs/adapter2-reference-repositories.md)
- [`docs/adapter2-unified-architecture.md`](docs/adapter2-unified-architecture.md)
- [`docs/adapter2-roadmap.md`](docs/adapter2-roadmap.md)

## Repository structure

```text
.
├── adapters/
│   ├── adapter1/                 # SAST and dependency analysis components
│   ├── adapter2/                 # Scope-aware assessment adapters and orchestration
│   │   └── payloads/
│   ├── adapter3/                 # Scheduling and regression components
│   └── shared/                   # Shared browser, JavaScript, and request helpers
├── docs/
│   ├── adapter2-current-state-audit.md
│   ├── adapter2-reference-repositories.md
│   ├── adapter2-roadmap.md
│   ├── adapter2-unified-architecture.md
│   ├── phase4-audit.md
│   ├── phase5-audit.md
│   ├── phase6-audit.md
│   ├── sprint1-integration.md
├── _legacy/                      # Archived historical regression test (excluded via pytest.ini testpaths)
│   └── phase7-audit.md
├── _legacy/                      # Archived historical regression test
├── mobile/                       # Project placeholder
├── notification/                 # In-process event bus
├── reporting/                    # JSON and CSV report exporters
├── tests/                         # Unit, regression, and controlled integration tests
├── website/                       # React/TypeScript web platform
├── api/                           # FastAPI + SSE web-platform backend
├── ai_security.py                # Untrusted evidence prep, injection flags, strict LLM JSON validator
├── knowledge.py                  # NVD/CWE/KEV/EPSS/OSV direct lookup + cache/provenance
├── knowledge_update.py           # Incremental official-feed RAG updater + rollback
├── rag.py                        # Local hybrid BM25/TF-IDF RAG index and benchmark
├── ml_rag_pipeline.py            # ML-guided multi-query RAG + report pipeline
├── llm_report.py                 # Deterministic + optional validated LLM reports
├── api_server.py                 # Abdallah local JSON API (ML/RAG/LLM/report endpoints)
├── config.py                     # YAML settings loader and Pydantic validator
├── config.yaml
├── core_engine.py
├── main.py
├── pytest.ini
├── requirements.txt
└── requirements-dev.txt
```

## Technology stack

- Python 3.10.11 development environment
- `httpx` / `httpcore` for asynchronous HTTP transport
- Playwright with a separately installed Chromium runtime for isolated Phase 6 verification
- Pydantic models for structured data
- `PyYAML` for validated configuration loading (`config.yaml`)
- `aiosqlite` for asynchronous SQLite persistence
- `pytest` and `pytest-asyncio` for tests

See [`requirements.txt`](requirements.txt) and [`requirements-dev.txt`](requirements-dev.txt) for dependency declarations.

## Installation

From the repository root on Windows PowerShell:

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install -r requirements-dev.txt
python -m pytest tests/ -v
```

The development requirements pin the tested HTTP, model, database, browser-automation, and test dependencies. Runtime requirements pin the HTTP client packages and Playwright; the remaining runtime packages specify minimum versions.

Phase 6 uses the pinned Playwright package and a separate Chromium download. Install it after the Python requirements:

```powershell
python -m playwright install chromium
```

On Linux:

```bash
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements-dev.txt
python -m playwright install chromium
# If your distribution needs browser system libraries:
python -m playwright install-deps chromium
```

## Configuration

`config.yaml` is loaded and validated by [`config.py`](config.py) (`load_settings`) and wired into [`main.py`](main.py) via `FindingsPipeline.from_settings(settings)`:

- `app.name`, `app.environment`, `app.log_level`: application metadata and Python logging level.
- `database.path`: SQLite database path (parent directory is created automatically).
- `ai.enabled`, `ai.base_url`, `ai.model`, `ai.timeout_seconds`: AI analysis settings (`enabled: false` by default; when disabled, no `httpx.AsyncClient` or network connection is created).
- `ai.trust_env` (default `false`) and `ai.proxy` (default `null`): `AIAnalysisLayer` disables environment proxy inheritance by default so `HTTP_PROXY`/`HTTPS_PROXY` cannot hijack or break local LLM connections unless explicitly configured.
- `scan.max_concurrency`, `scan.request_timeout_seconds`, `scan.respect_scope`: bounded scan and AI concurrency settings.
- `scan.browser_disable_sandbox_for_dev` (default `false`): **dev-only opt-in** for unprivileged containers where Chromium's sandbox cannot start. Leave `false` in production and for untrusted targets.
- `ml.enabled` (default `false`) and `ml.model_path`: advisory classical-ML triage using a bounded JSON artifact; missing/corrupt artifacts fall back to no ML.
- `knowledge.cache_dir`, `knowledge.update_dir`, update limit, TTLs, timeout, offline mode, and rate-limit interval for direct lookup and incremental knowledge updates.
- `rag.index_path`, `rag.top_k`, and `rag.method` for the local hybrid RAG index.
- `api.host` / `api.port` for the local JSON API. Set `AI_LOOK_API_TOKEN` in the environment before binding beyond loopback.

Do **not** put credentials or API keys in `config.yaml` (`config.py` rejects secret keys in YAML). If an authenticated AI endpoint is used, provide the key via the `AI_LOOK_AI_API_KEY` environment variable.

## Usage

Zero-argument invocation initializes and closes the Core Engine:

```powershell
python main.py
```

Run the loopback lab benchmark (no external target):

```powershell
.venv\Scripts\python.exe main.py benchmark --json reports\benchmark.json
```

Run offline SAST, SCA, or both. SCA needs a local advisory database to match
known vulnerabilities; without one it inventories dependencies only:

```powershell
.venv\Scripts\python.exe main.py scan-code <path> --advisory-db advisories.json `
  --json reports\code.json --csv reports\code.csv
.venv\Scripts\python.exe main.py code-benchmark --json reports\code-benchmark.json
```

See [`docs/sprint3-sast-sca.md`](docs/sprint3-sast-sca.md) for rules, advisory
format, lifecycle behavior, exit codes, and limitations.

Train/evaluate optional classical ML triage and enable it per scan:

```powershell
.venv\Scripts\python.exe -m pip install -r requirements-ml.txt
.venv\Scripts\python.exe main.py audit-dataset --download
.venv\Scripts\python.exe main.py train-ml
.venv\Scripts\python.exe main.py audit-bigdata --download
.venv\Scripts\python.exe main.py train-ml-big
.venv\Scripts\python.exe main.py ml-benchmark
.venv\Scripts\python.exe main.py scan-code <path> --ml
```

See [`docs/sprint4-ml-triage.md`](docs/sprint4-ml-triage.md) for the original
dataset/safety contract and
[`docs/sprint4-1-bigdata-ml.md`](docs/sprint4-1-bigdata-ml.md) for the merged
389,643-record corpus, model benchmark, and shipped
`merged-corpus-tfidf-classical-v2` artifact. `train-ml-big --export` overwrites
the artifact and should only be used after checking held-out results.

Use Sprint 5 knowledge, RAG, report, and API commands:

```powershell
.venv\\Scripts\\python.exe main.py lookup cwe CWE-79
.venv\\Scripts\\python.exe main.py enrich --cve CVE-2024-12345 --cwe CWE-79
.venv\\Scripts\\python.exe main.py rag-index --docs docs --docs README.md
.venv\\Scripts\\python.exe main.py rag-search "SQL injection remediation"
.venv\\Scripts\\python.exe main.py rag-benchmark --index data\\rag-index.json
.venv\\Scripts\\python.exe main.py report --input findings.json --language ar --audience executive
.venv\\Scripts\\python.exe main.py pipeline-report --input findings.json --ml --language ar
.venv\\Scripts\\python.exe main.py ml-rag-benchmark
.venv\\Scripts\\python.exe main.py knowledge-update --limit 200
.venv\\Scripts\\python.exe main.py knowledge-status
.venv\\Scripts\\python.exe main.py serve --host 127.0.0.1 --port 8765
```

See [`docs/sprint5-rag-llm-api.md`](docs/sprint5-rag-llm-api.md),
[`docs/sprint5-1-ml-rag-auto-update.md`](docs/sprint5-1-ml-rag-auto-update.md),
and [`docs/data-storage.md`](docs/data-storage.md). This `serve` API is JSON-only; the separate FastAPI/React web platform lives under `api/` + `website/` (see `docs/web-platform-architecture.md`).

Run a bounded authorized scan. `--authorized` is required; without it the CLI
fails before network access. Scope defaults to the target host and port only:

```powershell
.venv\Scripts\python.exe main.py scan https://example.test/ --authorized `
  --max-pages 25 --max-depth 2 --max-requests 300 --max-seconds 180 `
  --json reports\scan.json --csv reports\findings.csv
```

For an authorized local lab only, add `--allow-private-ips`. The crawler is
same-origin and bounded by pages/depth/time; every request also reserves from
the shared scan budget. SQLi/XSS verification currently supports discovered
GET query inputs. POST forms are discovered and reported as skipped, not
submitted.
Run authorized Adapter 2 assessments, retests, or persistent missions via the scope-required CLI (missing or out-of-scope `--scope-file` exits with code `2` and zero requests):

```powershell
python main.py assess --scope-file scope.json --target http://127.0.0.1:13000/portal --project-id lab-demo --check-exposures --enable-lab-fixtures --output-json report.json --output-csv report.csv --output-sarif report.sarif.json --allow-private-ips
python main.py retest --scope-file scope.json --target http://127.0.0.1:13000/portal --project-id lab-demo --enable-lab-fixtures --output-json retest.json --output-csv retest.csv --output-sarif retest.sarif.json --allow-private-ips
python main.py mission run --scope-file scope.json --target http://127.0.0.1:13000/ --project-id lab-demo --mission-id m-001 --allow-private-ips
python main.py mission status --mission-id m-001 --db-path data/lifecycle.db
```

See [`docs/adapter2-final-handover-report.md`](docs/adapter2-final-handover-report.md) for the complete architecture, capability matrix, and Level 3 benchmark summary, and [`lab/README.md`](lab/README.md) for the isolated Docker Compose lab manifests.

## Deep integration (unified enrichment)

Every PRESENT finding — DAST (`assess`/`mission`/`retest`/authz/HAR/Nuclei),
Adapter-1 SAST/SCA, and API code-scan — passes once through
`FindingsPipeline.process` into unified advisory enrichment
(`enrichment.py`): classical-ML triage (class/CWE top-k, bounded priority
adjustment), authoritative lookup (cache-only by default; `--enrich-network`
for live, `--no-enrich` to disable), and ML-guided hybrid RAG citations with
prompt-injection flags. Deterministic verification remains the only authority
for status/severity/CWE/CVSS; ML/LLM/agents never confirm, delete, or promote
candidates. The bounded crawler feeds Hamza's asset graph/ledger, Adapter-1
SAST/SCA run as governed `code.sast`/`code.sca` tools, the planner receives
sanitized ML/RAG context (propose-only; policy gate decides), and the real
Groq Qwen profile registers into the model router (opt-in, validator +
citation allowlist + deterministic fallback). Dashboard/API expose ML/RAG/
lookup, AI-stack and knowledge status, validated Arabic/English report
generation, HTML export, and a unified lab-fixture benchmark. See
[`docs/deep-integration.md`](docs/deep-integration.md) for the data flow,
real-vs-mock matrix, limitations, and a Jira-ready summary.

```powershell
.venv\Scripts\python.exe main.py enrichment-status
.venv\Scripts\python.exe main.py unified-benchmark
```

## Testing

Run the complete test suite from the repository root (`pytest.ini` sets `testpaths = tests` so `_legacy/` is excluded from collection):

```powershell
python -m pytest -v
```

Run the Sprint 1 AI and configuration hardening tests:

```powershell
python -m pytest tests/test_sprint1_hardening.py -v
```

Run the real-browser Phase 6 integration and security matrix:

```powershell
python -m pytest tests/test_phase6_xss_verification.py -v
```

The browser tests use only controlled loopback fixtures. They require the pinned Playwright package and installed Chromium runtime. On Linux containers without user-namespace support, Chromium's default `chromium_sandbox=True` fails to launch and Phase 6 reports `outcome="BLOCKED"` with `failure_category="browser_unavailable"` (distinct from `verification_blocked` and `not_verified`).

The suite covers Core lifecycle behavior, adapter contracts, scope enforcement, request safety and TLS, budget accounting, detector behavior, Phase 5 safe SQLi verification, Phase 6 isolated Chromium reflected-XSS verification, Phases 7-25 asset intelligence, model routing, planner/workers, authz, extended verifiers, retest, SARIF, labs, mission control, browser intelligence, multi-identity authorization, multi-model orchestration and competitive benchmarks, the FastAPI web-platform API, and the AI layer (hardening, crawler/CLI, SAST/SCA, Classical ML triage, hybrid RAG, knowledge updates, LLM providers and ML->RAG pipeline) — **464 tests total**. On Windows with the pinned Chromium runtime, the deep-integration suite completed with `463 passed, 1 failed` in one full run (1 deprecation warning from FastAPI/OpenTelemetry); the single failure (`test_autonomous_offline_assessment_end_to_end`, XSS assertion under load) passed on standalone rerun. `compileall` passed. Frontend: `npm test` 7 passed and `npm run build` succeeded (chunk-size warning only). `npm audit` reports 5 vulnerabilities (1 moderate, 2 high, 2 critical) in frontend dev dependencies; available fixes require breaking upgrades (jsdom 29 / vitest 5), so they are documented here rather than force-applied.

## Security and safety design

- Targets must be explicitly authorized; scope failures are fail-closed.
- Request reservations are atomic and keyed by scan and canonical origin. Invalid origins fail closed.
- Redirects are separately authorized, and cross-origin credentials are stripped.
- DNS results are validated and the selected address is pinned for transport.
- Request and response sizes and timeouts are bounded; incomplete or undecoded responses cannot support negative detection claims.
- Evidence redaction removes sensitive headers, common credential values, and configured secrets.
- **AI safety contract:** evidence sent to `AIAnalysisLayer` is sanitized via `adapters/adapter2/redaction.py`, bounded in item count and character length, marked as `<untrusted_evidence>`, and scanned for heuristic prompt-injection telemetry flags (defense-in-depth signal only). LLM responses must pass strict `AIAnalysisDraft` JSON validation (`ai_security.py`); tool/action requests and any attempt to alter `status`, `severity`, `confidence`, `target`, `parameter`, `fingerprint`, `cwe_id`, or `cvss_score` are rejected while preserving the original `Finding` and setting `requires_human_review = True`.
- Phase 6 browser traffic is fulfilled only from the shared scope-aware, DNS-pinned RequestEngine; redirects are stopped, WebSockets are blocked, and browser-side local storage is isolated to a fresh temporary context.
- WAF probes are harmless. SSRF, LFI, and CMDi do not issue external, internal-service, system-file, or arbitrary-command probes.

## Current limitations

- SQLi verification supports only conservative numeric and bare single-quoted string input grammars and Boolean controls. Other SQL contexts and DBMS products are unsupported; the controlled vulnerable and parameterized integration fixtures use SQLite. The CLI invokes the explicit orchestrator with timing and UNION probes disabled.
- Phase 6 supports reflected GET query inputs only when the inert marker is a uniquely parsed HTML body text node. Attribute, JavaScript-string, JSON, stored, blind, DOM-only, POST, and authenticated XSS verification are unsupported. Read [`docs/phase6-audit.md`](docs/phase6-audit.md) before invoking the explicit browser workflow.
- SSRF requires an owned allowlisted callback receiver and bounded interaction wait before controlled verification.
- LFI requires a test-owned temporary sentinel file and verification limited to that fixture.
- Command Injection requires a controlled fixture with a bounded deterministic signal; arbitrary commands are not sent.
- Sprint 2 exposes a CLI, bounded same-origin crawler, WAF/fingerprint observation, SQLi/XSS verification for GET query inputs, and JSON/CSV reports. Sprint 3 adds offline Python SAST and local-advisory SCA on the unified lifecycle. Sprint 4 adds optional advisory classical-ML triage and Sprint 4.1 replaces its artifact with a merged-corpus model (389,643 labeled records after dedup); its false-positive model remains experimental and lab-trained, not production evidence. Sprint 5 adds direct knowledge lookup, local hybrid RAG, validated report generation, and a JSON API. Sprint 5.1 connects advisory ML to RAG retrieval and adds incremental official-feed knowledge updates with atomic publish/rollback. Hamza Phases 7-25 add authenticated scanning, lab-gated SSRF/LFI/command-injection verification, mission orchestration, multi-model orchestration, competitive benchmarking, and the web platform. Multi-language SAST and full cross-file taint analysis remain future work.
- **Validation status taxonomy:**
  - *Implemented & unit/fixture-verified:* Phases 0–25 (Core, Scope, RequestEngine, SQLi, XSS, CMDi, Exposure, Authz, Mission Controller, Browser/HAR Intelligence, Multi-Model Orchestration, Benchmark Platform).
  - *Tested with mocks:* Multi-model specialist routing (Phase 24), `ModelRouter` provider protocols & failover (Phase 8), and Mode A–D benchmark runners (Phase 25). Live external AI providers and restricted Mythos-class models are **not configured / unavailable** on this host.
  - *Tested against real Docker applications:* 11 Phase 18 Docker E2E runs (`artifacts/phase18/`), real-shell `ailook-cmdi-fixture`, Nuclei `v3.11.1` observations, Trivy `0.77.0` image scan, WAF rule `990103`, and manual crAPI A/B checks.
  - *Not yet validated / planned:* GitHub Actions CI (`0` remote workflows configured) and external `ARTEX` / Mythos-class benchmark runs (`UNAVAILABLE`). The web operator dashboard UI is implemented under `website/` with the FastAPI backend under `api/`; see `docs/web-platform-architecture.md` for its honesty matrix.
- SQLi verification supports conservative numeric and bare single-quoted string input grammars and Boolean controls; unsupported grammars fail closed to `SKIPPED`/`INCONCLUSIVE`.
- Active `COMMAND_INJECTION`, `SSRF`, `LOCAL_FILE_INCLUSION`, and `PATH_TRAVERSAL` checks remain hard-gated to loopback targets with explicit lab flags (`--enable-lab-fixtures`).
- `SESSION_MANAGEMENT_WEAKNESS` cookie-flag checks and `WEAK_TLS_CONFIGURATION` downgrade probes remain `BLOCKED_BY_DESIGN` to keep protected `request.py` unchanged.

## Roadmap

Phases **0–25** are delivered sequentially via PRs #2–#24. See [`docs/adapter2-roadmap.md`](docs/adapter2-roadmap.md), [`docs/ai-look-strategic-architecture.md`](docs/ai-look-strategic-architecture.md), and [`docs/ai-look-competitive-positioning.md`](docs/ai-look-competitive-positioning.md).

## Contribution and license

There is no `CONTRIBUTING.md` or `LICENSE` file in the repository. Contributions should preserve authorization, fail-closed behavior, evidence integrity, and candidate-versus-confirmed separation. No license terms are asserted by this README.

## How the fine-tune is wired into the project (not a separate demo)

The adapter weights are a separate artifact (GitHub Release / HF Space) — that
is normal for model weights. **Inference is integrated into the project**: the
Balanced / Highest Accuracy presets call the Space through the project's own
explainer chain, and every response passes the same validator + CWE citation
filter + authoritative-invariance checks as Groq.

```text
Scanner -> Deterministic Verifier -> Classical ML triage -> Authoritative Lookup
        -> RAG (citations) -> QLoRA Space endpoint (ZeroGPU, Gradio queue API)
        -> Validator + CWE citation filter -> Report (provenance recorded)
Fallback: QLoRA Space -> Groq -> deterministic template
Config:   AI_LOOK_QLORA_SPACE_URL (default: public Space)
          AI_LOOK_QLORA_SPACE_ENABLED=0 disables it; no secrets needed.
Verified: project chain generate() -> llm_used=true,
          generator=llm:qlora-space:qwen2.5-1.5b-adapter-v4,
          CONFIRMED/HIGH/CWE-89 unchanged, citation cwe-89-sqli#0,
          prompt-injection in evidence flagged and ignored, ~27s live.
```
