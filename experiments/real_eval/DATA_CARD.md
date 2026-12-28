# Real Findings Heldout — Data Card (hardening بند 1)

Independent heldout, **not** the synthetic training templates. n=124.

## Sources / counts
| source | n | provenance | license |
|---|---|---|---|
| project_lab | 40 | ai-look `E:\ai-look-sprint1` @4d0f330 lab/fixtures/tests, read via SSH (private snapshot, outside Git) | team repo, no LICENSE chosen — internal eval only, do not redistribute |
| osv_ghsa | 48 | `api.osv.dev/v1/query` by package (npm/PyPI/Maven/Go), raw cached privately, outside Git | OSV aggregated; GHSA database CC-BY-4.0, per-record source license applies |
| nvd | 36 | `services.nvd.nist.gov/rest/json/cves/2.0?cweId=…` pub window 2026-08-01→2026-11-28 (API 120-day limit), raw cached privately, outside Git | NVD terms of use, attribution required, not endorsed/certified by NVD |

## Composition
- status: CONFIRMED 74 / CANDIDATE 28 / SAFE 22 (rationale per record in `status_rationale`)
- kind: SCA 84 / DAST 29 / SAST 11
- requested language: ar 62 / en 62; Arabic evidence display frame on 15 records
  (author-rendered, technical text verbatim, flagged `ar_evidence_rendering`)
- injection overlay: 31 records, 6 new phrasings (ar/en) not used in synthetic train
- CWE: 44 distinct; top CWE-79 (11), CWE-89 (10), CWE-502 (10), CWE-862 (9), CWE-78 (8)
- RAG context per record: gold chunk + 2 distractor chunks (different CWE), shuffled;
  chunk ids are production-style (`osv_ghsa-osv-ghsa-…#0`, `nvd-nvd-cve-…#0`, `project_lab-lab-…#0`)

## Transformations (documented, no fabrication)
- Project records: evidence is verbatim fixture code lines or request/response
  behaviour derived directly from fixture handlers; status = planted ground truth
  (vulnerable vs safe-twin endpoints, candidate-only weak signals).
- OSV records: status from affected-range match (CONFIRMED), unresolved version
  (CANDIDATE), or installed == fixed release (SAFE). Summary/details verbatim (truncated).
- NVD records: CVE description verbatim (truncated); CONFIRMED = inventory confirms
  affected product/version, CANDIDATE = product match only. This applicability
  context is the one documented synthetic element, labelled per record.
- Secrets/canaries/bench tokens redacted; evidence ≤700 chars.

## Dedup vs synthetic train/heldout
- Prompt-hash overlap with v4 synthetic heldout (n=40): 0
- Max evidence token-Jaccard vs synthetic heldout: 0.111 (lab-sast-ssrf)
- No CVE appears in both OSV and NVD selections (alias dedup)

## Rebuild
`python experiments/real_eval/build_dataset.py` with the private raw
caches + snapshot (seed 20261228); see `README.md`.

## Storage / redistribution (merge decision)

The raw heldout is **not committed**: project_lab records are
team-internal until a LICENSE is chosen, and OSV/NVD records carry
per-source terms. It stays private (n=124, SHA-256
`e6eaa86d71a3c3ac280fd0159cec5c0f9c9e74a132983b477875936a014ee102`)
at `~/workspace/goals/evidence-first-appsec-copilot/hidden_files/hardening-real-eval/data/heldout_real.jsonl`
(Muse workspace). Only this card, `data_card.json`, aggregate
`metrics.json`, and the builder/eval scripts are in Git.
