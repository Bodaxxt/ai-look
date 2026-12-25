<div align="center">

# AI Look

### An AI-Augmented, Lifecycle-Wide Web Application Security Assessment Platform

![Phases 0–6 accepted](https://img.shields.io/badge/Phases%200%E2%80%936-Accepted-691A26)
![Python 3.10](https://img.shields.io/badge/Python-3.10-36454F?logo=python&logoColor=white)
[![GitHub stars](https://img.shields.io/github/stars/hamzawy-s/ai-look?style=flat&color=691A26)](https://github.com/hamzawy-s/ai-look/stargazers)

AI Look combines deterministic security checks with structured evidence, finding lifecycle management, coverage tracking, reporting, and AI-assisted explanation. Security evidence remains authoritative: AI can help explain findings and remediation, but does not independently confirm vulnerabilities or change technical findings.

[Architecture](#architecture) · [Workflow](#assessment-workflow) · [Capabilities](#implemented-capabilities) · [Setup](#installation) · [Testing](#testing) · [Limitations](#current-limitations)

</div>

---

## Overview

Security assessment tools often blur the distinction between a suspicious response and a verified vulnerability. AI Look keeps those stages separate. Authorized adapters execute bounded checks, retain request and response evidence, and report unverified observations as candidates. Only confirmed Core Findings enter the finding lifecycle and its AI analysis path.

The repository contains a shared Core Engine, scope and HTTP request controls, DAST orchestration, offline Python SAST, offline SCA, coverage collection, and report exporters. `main.py` exposes bounded DAST and code-scan CLIs; a service API is not exposed yet.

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
    I --> K{Result type}
    K -->|DetectionCandidate| L[Candidate assessment report]
    K -->|Confirmed Core Finding| M[Existing FindingsPipeline]
    M --> N[Finding lifecycle and persistence]
    M --> O[Eligible AI explanation and remediation]
    J --> P[Assessment report]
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
| SSRF, LFI, Command Injection | Adapter interfaces are present, but scans report **SKIPPED** pending controlled verification workflows. |
| Orchestration and reporting | Deduplicated coverage, confirmed-finding lifecycle integration, and separate candidate reporting. |
| SAST | Offline Python AST analysis with bounded intra-file taint tracking for SQL/command/code injection, unsafe deserialization, hardcoded secrets, path traversal, SSRF, and weak hashes. Target code is never executed. |
| SCA | Offline inventory of Python/npm manifests matched against a local JSON advisory database through a provider interface. No live OSV/NVD lookup is performed. |
| Classical ML triage | Optional advisory TF-IDF classifier for vulnerability class/CWE suggestions, experimental false-positive risk, and bounded priority adjustment. ML never confirms/discards findings or changes authoritative fields. |
| Knowledge lookup | Direct NVD CVE, MITRE CWE, CISA KEV, FIRST EPSS, and OSV lookup with cache TTL, provenance, offline/stale fallback, and rate-limit handling. |
| Hybrid RAG | Local BM25 + TF-IDF vector + reciprocal-rank fusion + reranking over seed remediation summaries, project docs, and explicitly licensed private corpus records. Results are cited and treated as untrusted. |
| ML-guided RAG + knowledge updates | Authoritative finding fields and sanitized evidence outrank confidence-weighted ML suggestions in multi-query retrieval. Official NVD/KEV/EPSS/OSV/CWE feeds update the local index incrementally with quarantine, validation, atomic publish, and rollback. |
| Reports and API | Deterministic Arabic/English technical/executive reports, optional replaceable OpenAI-compatible LLM behind a strict validator, and a local JSON API. No dashboard/frontend is served. |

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

Phase 4 validation is recorded in [`docs/phase4-audit.md`](docs/phase4-audit.md). The original Windows Python 3.10.11 Phase 4 run recorded 242 collected and passing tests, 34 focused Phase 4 tests, a passing compile check, and a passing Phase 0–3 plus adapter regression set. The GitHub synchronization also retains and updates a remote-only Core fingerprint regression test; the combined repository suite therefore has one additional test.

Phase 5 design, security boundaries, independent review results, and validation are recorded in [`docs/phase5-audit.md`](docs/phase5-audit.md). Phase 6 design, browser network controls, independent review, validation, and limitations are recorded in [`docs/phase6-audit.md`](docs/phase6-audit.md).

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
│   ├── phase4-audit.md
│   ├── phase5-audit.md
│   ├── phase6-audit.md
│   └── sprint1-integration.md
├── _legacy/                      # Archived historical regression test (excluded via pytest.ini testpaths)
├── mobile/                       # Project placeholder
├── notification/                 # In-process event bus
├── reporting/                    # JSON and CSV report exporters
├── tests/                         # Unit, regression, and controlled integration tests
├── website/                       # Project placeholder
├── ai_security.py                # Untrusted evidence prep, injection flags, strict LLM JSON validator
├── knowledge.py                  # NVD/CWE/KEV/EPSS/OSV direct lookup + cache/provenance
├── knowledge_update.py           # Incremental official-feed RAG updater + rollback
├── rag.py                        # Local hybrid BM25/TF-IDF RAG index and benchmark
├── ml_rag_pipeline.py            # ML-guided multi-query RAG + report pipeline
├── llm_report.py                 # Deterministic + optional validated LLM reports
├── api_server.py                 # Local JSON API only; no frontend/dashboard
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

Initialize the core only:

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
and [`docs/data-storage.md`](docs/data-storage.md). The API is JSON-only and
does not serve a dashboard or frontend.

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

The suite covers Core lifecycle behavior, adapter contracts, scope enforcement, request safety and TLS, budget accounting, detector behavior, reporting, and controlled localhost integration through the real Phase 3 Request Engine. The Phase 5 validation run passed 51 focused Phase 5 tests and 294 total tests on Windows Python 3.10.11; compileall also passed. See the audit reports for baseline and Phase 5 details.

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
- Sprint 2 exposes a CLI, bounded same-origin crawler, WAF/fingerprint observation, SQLi/XSS verification for GET query inputs, and JSON/CSV reports. Sprint 3 adds offline Python SAST and local-advisory SCA on the unified lifecycle. Sprint 4 adds optional advisory classical-ML triage and Sprint 4.1 replaces its artifact with a merged-corpus model (389,643 labeled records after dedup); its false-positive model remains experimental and lab-trained, not production evidence. Sprint 5 adds direct knowledge lookup, local hybrid RAG, validated report generation, and a JSON API, but no dashboard/frontend. Sprint 5.1 connects advisory ML to RAG retrieval and adds incremental official-feed knowledge updates with atomic publish/rollback. Authenticated scanning, POST verification, active SSRF/LFI/command-injection verification, multi-language SAST, and full cross-file taint analysis remain future work.

## Roadmap

**Phases 5 and 6 — Safe SQLi Verification and Safe Reflected XSS Verification** are accepted. Later phases remain provisional until separately defined.

## Contribution and license

There is no `CONTRIBUTING.md` or `LICENSE` file in the repository. Contributions should preserve authorization, fail-closed behavior, evidence integrity, and candidate-versus-confirmed separation. No license terms are asserted by this README.
