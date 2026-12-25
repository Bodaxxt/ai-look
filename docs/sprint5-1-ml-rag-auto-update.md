# Sprint 5.1 — ML-guided RAG + automatic knowledge updates

Sprint 5.1 connects the advisory classical-ML triage model to hybrid RAG and
adds an incremental official-feed updater. It intentionally adds no
dashboard or frontend.

## Authority order

```text
Deterministic scanner finding
  -> authoritative type/CWE/CVE query (weight 3.0)
  -> sanitized finding/evidence query (weight 1.5)
  -> ML class/CWE suggestions (probability >= 0.20, max weight 1.5;
     conflicts with known scanner fields are halved)
  -> weighted multi-query RRF + authoritative reranking
  -> direct NVD/CWE/KEV/EPSS/OSV lookup for authoritative IDs only
  -> optional LLM report behind the existing validator
```

ML suggestions are labelled advisory in queries and pipeline output. They are
never used as direct-lookup identifiers and cannot change status, severity,
CWE, CVE, CVSS, or fingerprint. Retrieved/feed text is untrusted, carries
citations/provenance/license, and is checked for prompt-injection flags.

## Pipeline CLI/API

```powershell
.venv\Scripts\python.exe main.py pipeline-report --input findings.json --ml --language ar --audience technical --output pipeline.json
.venv\Scripts\python.exe main.py ml-rag-benchmark
```

Flags: `--ml`, `--no-rag`, `--no-enrich`, `--offline`, and `--use-llm`.
The LLM remains disabled by default; `--use-llm` uses the configured
OpenAI-compatible adapter and falls back to the deterministic report if
validation fails.

API additions:

- `POST /v1/pipeline/report`
- `GET /v1/knowledge/status`

Knowledge updates are not exposed as a network-triggered API operation; run
them from the local CLI/scheduler.

## Knowledge updater

```powershell
.venv\Scripts\python.exe main.py knowledge-update --sources nvd,kev,epss,osv,cwe --limit 200
.venv\Scripts\python.exe main.py knowledge-status
.venv\Scripts\python.exe main.py knowledge-rollback
```

Sources and behavior:

- NVD: modified-CVE window from the stored watermark (capped to 120 days/run).
- CISA KEV: catalog entries added after the watermark.
- FIRST EPSS: scores for CVE IDs discovered in the current batch.
- OSV: records for CVE/advisory IDs discovered in the current batch.
- MITRE CWE: records for CWE IDs discovered in the batch, or a small common
  CWE set when the batch has none.

The updater stores local state/documents/quarantine/manifest under
`data/knowledge-updates/` and the index at `data/rag-index.json`; both are
Git-ignored. It deduplicates by document ID/content hash, quarantines
malformed or provenance-incomplete records, builds and validates a candidate
index, atomically publishes it, and retains `rag-index.json.previous` for
rollback. Watermarks advance only after validated publication. Feed rate
limits are respected with per-host spacing and one bounded 429/503 retry.
Secrets (`NVD_API_KEY`, LLM/API keys) come from environment variables only.

Schedule on Windows with:

```powershell
powershell -ExecutionPolicy Bypass -File scripts\schedule-knowledge-update.ps1
```

On Linux, `scripts/schedule-knowledge-update.sh /path/to/ai-look` prints a
cron line to install manually.

## Limits

- EPSS/OSV/CWE enrichment is batch-driven; this avoids bulk downloads and
  respects source rate limits, but it is not a full mirror of those databases.
- The ML-guided benchmark is synthetic/finding-like over seed guidance. It
  measures retrieval plumbing and wrong/low-confidence behavior, not general
  semantic-search quality.
- Feed documents can contain prompt-injection text; they remain untrusted and
  citation-bound in reports.
