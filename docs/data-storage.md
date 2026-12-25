# Data and model storage decision

## Decision

- **Model artifact:** versioned in Git as `models/ml_triage.json` because it is
  a small bounded JSON file (1,374,273 bytes for
  `merged-corpus-tfidf-classical-v2`) with metrics, metadata, and SHA-256 in
  `docs/sprint4-1-metrics.json`.
- **Raw/working corpus:** not stored in Git/GitHub. It is large and has mixed
  source licenses/provenance, so it belongs in a private local archive with a
  manifest, not in the repository history.
- **Lightweight reproducibility files:** training/audit scripts, mapping code,
  metrics, and `docs/sprint4-1-archive-manifest.json` stay in Git.

## Private Sprint 4.1 archive

- Windows location: `E:\ai-look-data\sprint4-1\ai-look-sprint4-1-data.tar.gz`
- Manifest: `E:\ai-look-data\sprint4-1\MANIFEST.json`
- Archive sidecar: `E:\ai-look-data\sprint4-1\ARCHIVE_SHA256.json`
- Archive bytes: 468,259,133
- Uncompressed bytes: 1,566,001,825
- Archive SHA-256:
  `74b372e954122956811402102069d311455411572171768902a0d217ff555c48`
- Contents: raw OffsecCyber, pwn-scenarios, NVD annual feeds, Fenrir,
  Trendyol, `corpus_labeled.jsonl`, `corpus_audit.json`, metrics, manifest,
  and restore notes.
- The Linux working copy was retained during Sprint 5; nothing was deleted.

The archive is private/local. Do not publish or redistribute it before
reviewing each source license and attribution requirement. In particular,
OffsecCyber is Apache-2.0 as distributed but aggregates mixed underlying
sources, pwn-scenarios data is CC-BY-4.0, and NVD/CWE/KEV/EPSS/OSV records
carry their own terms.

## Restore

```powershell
Set-Location E:\ai-look-data\sprint4-1
Get-FileHash .\ai-look-sprint4-1-data.tar.gz -Algorithm SHA256
tar -xzf .\ai-look-sprint4-1-data.tar.gz
```

After extraction, verify each file against `files[]` in `MANIFEST.json`.
The extracted `sprint4-1/` directory can be used as the Sprint 4.1
`data/bigdata` equivalent for `audit-bigdata` / `train-ml-big` workflows.
