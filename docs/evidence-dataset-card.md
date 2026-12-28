# Scanner Evidence Dataset — Data Card (hardening item 4)

## What this is

A labelled candidate/false-positive dataset built **only** from authorized
local labs and fixtures already in this repository, by actually running the
project's own SAST/SCA adapters and loopback DAST lab. Purpose: measure
FP-risk / candidate prioritization (advisory ML only — it never confirms,
discards, or demotes a deterministic finding).

Raw rows live **outside Git** at `E:\ai-look-hardening-private\evidence-dataset\`
(`evidence-dataset.jsonl` + `manifest.json` with SHA-256). Only this card,
the builder code, tests, and aggregate metrics
(`evidence-dataset-metrics.json`) are committed.

## Sources and provenance

| Source group | Rows | Origin |
|---|---|---|
| `sast_variants` | 240 | Systematic documented variants (8 per template, 30 templates, 8 families: sqli, cmdi, codeinj, deser, pathtraver, ssrf, secrets, crypto_weak) of the patterns in `tests/fixtures/code_lab`. Each family has vulnerable twins (tainted/dynamic) and safe twins (near-miss that may trigger the scanner, and clean). |
| `sca_variants` | 16 | Manifest twins (below/at/above fixed version, range specifiers) against the checked-in synthetic advisories `TEST-ADVISORY-0001/0002`. Not real CVEs. |
| `code_lab_fixture` | 10 | The checked-in `vulnerable.py` / `safe.py` fixture + its SCA manifests, scanned as-is. |
| `dast_lab` | 3 | One loopback scan of `lab.py` (SQLi/XSS vulnerable+safe endpoints). PRESENT findings only. |

No external data, no external targets, no SecureCode, no raw corpus reuse.
Evidence in rows is sanitized (secrets redacted, loopback ports normalized,
truncated). Generated secret values in templates are fakes and are redacted
before storage (tested).

## Labels

- `ground_truth`: authored twin label (`vulnerable` / `safe`).
- `scanner_outcome`: `confirmed` (deterministic CONFIRMED/REOPENED),
  `candidate` (OPEN, unpromoted), or `no_finding`.
- `is_fp_candidate`: for candidate/confirmed rows, 1 if the twin is safe.
- Features: the existing `false_positive_features` set plus generic
  code-context signals (allowlist dict, validation check, constant
  assignment, fixture/checksum comment, input source, sanitizer) — no label
  leakage fields (template kind/notes are not features).

## Counts (2026-12-28 build, variants=8, DAST on)

- 269 rows: 105 confirmed, 84 candidate, 80 no_finding.
- By truth: vulnerable:confirmed 81, vulnerable:candidate 43,
  safe:candidate 41, safe:confirmed 24, safe:no_finding 80,
  vulnerable:no_finding 0.
- Candidate pool for FP modelling: 189 rows (124 TP, 65 FP), 28 split groups.
- Scanner reading: on these twins the SAST/SCA/DAST stack never missed a
  vulnerable twin, but 65/145 safe twins that produced a row were flagged
  (24 of them at CONFIRMED status — e.g. pickle of own constant, SSRF after
  allowlist validation, fixture-labelled secrets). That is exactly the FP
  surface FP-risk modelling must rank, and status alone cannot separate it.

## Evaluation (group K-fold, twins/templates never split)

| Model | AUC(FP) | Brier | LogLoss | ECE | Acc@0.5 | P@20 | P@50 |
|---|---|---|---|---|---|---|---|
| New logistic (context features) | 0.657 | 0.180 | 0.977 | 0.185 | 0.825 | 0.25 | 0.68 |
| Shipped FP model (current artifact) | 0.663 | 0.328 | 1.400 | 0.330 | 0.635 | 1.00 | 0.84 |
| Confidence only (1 − confidence) | 0.704 | 0.244 | 0.696 | 0.190 | 0.651 | 1.00 | 1.00 |
| Status only (OPEN ⇒ FP) | 0.634 | 0.302 | 0.908 | 0.265 | 0.635 | 1.00 | 0.84 |

Source-heldout: training without SAST variants and testing on them gives
AUC 0.673 (new) vs 0.688 (shipped); DAST heldout is n=3 (AUC 1.0, meaningless
alone); SCA/code-lab heldout are single-class (no FP rows — scanner was exact
there). Family-heldout AUCs range 0.0 (cmdi) to 1.0 (several families):
generalization across vulnerability families is unstable at this size.
Latency: ~0.015 ms/row predict (stdlib logistic).

## Verdict — do not ship the new model

The new logistic improves Brier/accuracy but **loses on prioritization**
(P@20 0.25 vs 1.00 for confidence-only) and does not beat the shipped model
on AUC. Per the project rule (default only if it wins on numbers and
safety), the shipped FP model stays, and confidence remains the strongest
single prioritization signal on this dataset. The dataset's value is the
labelled twin surface and the regression harness, not a new model.

## Limitations (read before quoting any number)

- **Small and synthetic.** 189 candidates from template variants of one
  fixture family set. Variants rename variables/functions/values; they do
  not add real-world diversity. Metrics measure separability on this
  distribution, **not** real-world FP rates.
- Safe near-miss labels encode judgement (e.g. md5 checksum, fixture
  secret, validated SSRF are labelled safe); another reviewer might label
  some as findings worth keeping. That disagreement is part of FP reality.
- DAST contributes 3 rows; SCA/code-lab contribute no FP rows. Source
  balance is poor by construction.
- Next real step: label candidates from authorized scans of the Docker lab
  apps (Juice Shop/crAPI) and human triage feedback, quarantined for review
  before training, then re-run this harness unchanged.

## License / redistribution

Team-internal. ai-look has no chosen license yet (see
`licensing-decision-ar.md`); do not redistribute the raw dataset until the
team decides. The builder code and aggregate metrics follow whatever
license the team eventually chooses for the repo.

## Reproduce

```powershell
python evidence_dataset.py --dast --out E:\ai-look-hardening-private\evidence-dataset --metrics-out docs\evidence-dataset-metrics.json
python -m pytest tests\test_evidence_dataset.py -q
```
