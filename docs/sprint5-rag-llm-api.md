# Sprint 5 — RAG + Direct Lookup + Replaceable LLM + Backend API

Sprint 5 adds a backend knowledge layer. It intentionally does **not** add a
dashboard, website frontend, desktop shell, or mobile UI.

## Architecture

```text
Deterministic findings / coverage / evidence
                |
                +--> Direct lookup (authoritative facts)
                |      NVD CVE, MITRE CWE, CISA KEV, FIRST EPSS, OSV
                |
                +--> Hybrid RAG (cited remediation/similar guidance)
                |      BM25 + TF-IDF vector + RRF + reranking
                |
                +--> Report generator
                |      deterministic template by default
                |      optional OpenAI-compatible LLM behind validator
                |
                +--> Local JSON API (future web/Tauri/mobile clients)
```

Authority invariant: lookup facts, deterministic status, CWE, CVSS, and
severity cannot be changed by ML, RAG text, or LLM output. Retrieved content
and evidence are untrusted data and are checked for prompt-injection flags.

## Direct lookup

`knowledge.py` provides:

- NVD CVE 2.0 lookup with description, CWE IDs, CVSS, status, references.
- MITRE CWE REST API lookup with name, description, consequences, mitigations,
  detection methods, and references when supplied by the API.
- CISA KEV catalog lookup by CVE.
- FIRST EPSS score/percentile by CVE.
- OSV lookup by vulnerability ID or package/ecosystem/version query.
- JSON cache with TTL, source URL, fetched-at timestamp, license/provenance,
  stale-cache fallback, offline mode, per-host rate limiting, and one bounded
  retry for HTTP 429/503.
- No invented facts: unavailable sources return `available=false` and a reason.

Secrets are environment-only: optional `NVD_API_KEY`, `AI_LOOK_AI_API_KEY`,
and `AI_LOOK_API_TOKEN`. They are rejected in `config.yaml`.

## Hybrid RAG

`rag.py` builds a rebuildable local JSON index from:

- project-authored seed remediation summaries pointing to authoritative CWE
  records;
- project Markdown/text documentation;
- optional private corpus JSONL only when the caller explicitly supplies a
  license/provenance label and allowed sources.

Retrieval methods compared on the same 28-query labeled set and an index of
seed + project docs (24 documents, 129 chunks, 471,265 bytes):

| Method | Recall@5 | MRR | nDCG@5 | Avg latency |
|---|---:|---:|---:|---:|
| BM25 | 0.9643 | 0.9179 | 0.9292 | 0.063 ms |
| TF-IDF vector | 0.9643 | 0.9196 | 0.9308 | 0.051 ms |
| Hybrid RRF | 0.9643 | 0.9179 | 0.9292 | 0.071 ms |
| Hybrid + rerank | 0.9643 | **0.9464** | **0.9511** | 0.207 ms |

Default is `hybrid_rerank`. The benchmark is small and project-specific; it
proves the retrieval plumbing and relative ordering on this query set, not
general semantic-search quality. No transformer embedding model is bundled.

Every result carries `citation_id`, document/source/license/URL, score,
untrusted flag, and prompt-injection flags.

## Replaceable LLM reports

`llm_report.py` always provides a deterministic Arabic/English technical or
executive report. An OpenAI-compatible local/cloud endpoint can be enabled in
config; it is disabled by default. LLM JSON must pass strict schema,
authority-field, citation allowlist, and forbidden-tool-key validation.
Invalid output falls back to the deterministic report and records the
validation error. Mock transport is included for offline tests.

## Backend API

`api_server.py` is a stdlib JSON API with no frontend:

- `GET /health`
- `GET /v1/findings`
- `GET /v1/lookup/cve/{id}`
- `GET /v1/lookup/cwe/{id}`
- `GET /v1/lookup/kev/{id}`
- `GET /v1/lookup/epss/{id}`
- `GET /v1/lookup/osv/{id}`
- `POST /v1/enrich`
- `POST /v1/rag/search`
- `POST /v1/report`

Safeguards: loopback by default, non-loopback bind refused without
`AI_LOOK_API_TOKEN`, bearer/API-key auth when a token is configured, 1 MiB
body limit, JSON validation, bounded identifier lists, no stack-trace leakage,
and no CORS/frontend surface. This API is the cross-platform boundary for a
future web UI, Tauri desktop app, or mobile companion.

## CLI

```powershell
.venv\Scripts\python.exe main.py lookup cve CVE-2024-12345
.venv\Scripts\python.exe main.py lookup cwe CWE-79
.venv\Scripts\python.exe main.py enrich --cve CVE-2024-12345 --cwe CWE-79
.venv\Scripts\python.exe main.py rag-index --docs docs --docs README.md
.venv\Scripts\python.exe main.py rag-search "SQL injection remediation"
.venv\Scripts\python.exe main.py rag-benchmark --index data\rag-index.json
.venv\Scripts\python.exe main.py report --input findings.json --language ar --audience executive --rag-query "SQL injection remediation"
.venv\Scripts\python.exe main.py serve --host 127.0.0.1 --port 8765
```

Private corpus ingestion requires explicit provenance, for example:

```powershell
.venv\Scripts\python.exe main.py rag-index `
  --corpus E:\ai-look-data\sprint4-1\sprint4-1\corpus_labeled.jsonl `
  --corpus-license "Private local research corpus; mixed sources - do not redistribute" `
  --allowed-source pwn_scenarios --max-records 50000
```

## Limits

- Live lookup quality depends on source availability and rate limits; cache
  provenance must be shown when stale data is used.
- CWE API response shapes can evolve; parser is tolerant but facts are only
  copied from returned fields.
- RAG seed summaries are guidance, not authoritative definitions.
- LLM report quality is not benchmarked against a real model in Sprint 5;
  validator/fallback behavior is tested with mock transport.
- No dashboard/frontend is included by explicit product decision.
