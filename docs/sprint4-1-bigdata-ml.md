# Sprint 4.1 — Big-Data Corpus + ML Model Benchmark

Sprint 4.1 enlarges the advisory ML triage corpus from OffsecCyber-only to a
merged, deduplicated, leakage-controlled corpus and benchmarks 18 model
configurations plus vectorizer and hyperparameter variants on identical
splits. Deterministic verification remains authoritative: ML cannot confirm,
discard, cancel, or change status/CWE/CVSS/severity. Full machine-readable
results, source revisions, and SHA-256 hashes are in
`docs/sprint4-1-metrics.json`.

## Corpus

Raw rows audited: OffsecCyber 60,517; pwn-scenarios 37,815; NVD CVE 2.0
2010–2026 412,117; Fenrir v2.1 99,870; Trendyol 53,201. Labels were never
invented: pwn classes use an explicit map, NVD classes come only from an
explicit CWE-to-class map, and Fenrir/Trendyol records are weak-labeled only
when the user text explicitly names exactly one class. Ambiguous/unmapped
records were excluded from supervised training.

After exact deduplication (22,988 dropped) and template-cluster capping
(6,579 dropped), the labeled corpus is **389,643 records**:
train 350,688 / valid 19,613 / test 19,342. Kept by source: OffsecCyber
57,605; pwn-scenarios 22,590; NVD 305,059; Fenrir weak-labeled 4,389;
Trendyol 0 (its weak-labeled records were exact duplicates of Fenrir records,
so it added no unique supervised data). Leakage checks: 0 groups in multiple
splits and 0 exact finding-text hashes across splits. NVD CVE groups inherit
the OffsecCyber split for shared CVEs.

Licenses/provenance: pwn-scenarios is CC-BY-4.0 (attribution required).
OffsecCyber is Apache-2.0 as distributed but has mixed underlying sources, so
redistribution/commercial use still needs source review. Fenrir/Trendyol are
Apache-2.0. This product uses the NVD feeds but is not endorsed or certified
by the NVD. Raw data stays in Git-ignored `data/bigdata/`.

## Protocol

- Model zoo training config: `merged_curated` (174,937 train records:
  OffsecCyber + pwn-scenarios + NVD capped at 6,000/class, no weak labels).
- Main text view: finding-like short text. User-only and user+assistant views
  are reported separately; assistant text can name the vulnerability and
  inflates scores, so it is not the headline.
- Selection on validation macro-F1 (finding view), tie-break top-3/ECE/latency.
  Test was touched once at the end for the winner and shipped Sprint 4 model.
- Dense SVD/tree/MLP/kNN models used TF-IDF→SVD-128 (explained variance
  0.325) and were sample-capped at 80,005 train records for compute/memory;
  linear models used the full curated train set. Splits/metrics were identical.
- Char TF-IDF was weaker for the two completed models. Char LinearSVC exceeded
  an 8-minute budget and word+char union TF-IDF was OOM-killed at 6 GiB shared
  memory; both are recorded as not run, not as model failures.
- No transformer was run: torch/transformers were not installed, there was no
  local model cache, and encoding 174,937 documents on 1.5 shared CPU / 6 GiB
  was not practical in this sprint. TF-IDF+SVD models are the local
  embedding-like comparison.

## Model zoo (validation, finding view, curated train)

| Model | Fit records | Accuracy | Macro-F1 | Top-3 | ECE | Fit s | Latency ms/doc |
|---|---:|---:|---:|---:|---:|---:|---:|
| linear_svc | 174937 | 0.794 | 0.683 | 0.907 | 0.549 | 155.2 | 0.0037 |
| passive_aggressive | 174937 | 0.774 | 0.679 | 0.887 | 0.089 | 49.522 | 0.0025 |
| sgd_hinge | 174937 | 0.782 | 0.673 | 0.892 | 0.431 | 25.983 | 0.0024 |
| sgd_log_loss | 174937 | 0.775 | 0.666 | 0.904 | 0.147 | 26.241 | 0.0024 |
| soft_voting_complement_nb+logistic_regression+sgd_log_loss | — | 0.767 | 0.655 | 0.902 | 0.219 | — | — |
| logistic_regression | 174937 | 0.754 | 0.638 | 0.895 | 0.034 | 26.955 | 0.0038 |
| svd128_xgboost | 80005 | 0.750 | 0.608 | 0.891 | 0.012 | 418.002 | 0.2021 |
| ridge | 174937 | 0.760 | 0.606 | 0.885 | 0.655 | 161.622 | 0.0037 |
| complement_nb | 174937 | 0.740 | 0.594 | 0.883 | 0.479 | 0.538 | 0.0025 |
| svd128_mlp | 80005 | 0.752 | 0.575 | 0.896 | 0.018 | 54.622 | 0.0186 |
| multinomial_nb | 174937 | 0.661 | 0.574 | 0.844 | 0.105 | 0.422 | 0.0025 |
| svd128_random_forest | 80005 | 0.718 | 0.569 | 0.860 | 0.193 | 184.529 | 0.0325 |
| svd128_lightgbm | 80005 | 0.750 | 0.555 | 0.891 | 0.084 | 451.979 | 4.9678 |
| svd128_extra_trees | 80005 | 0.700 | 0.552 | 0.850 | 0.221 | 22.524 | 0.0427 |
| svd128_knn15 | 80005 | 0.669 | 0.526 | 0.824 | 0.024 | 0.181 | 1.0454 |
| svd128_logreg | 174937 | 0.663 | 0.487 | 0.824 | 0.028 | 58.067 | 0.001 |
| svd128_hist_gradient_boosting | 80005 | 0.667 | 0.456 | 0.847 | 0.146 | 21.611 | 0.2137 |
| rules_baseline | — | 0.358 | 0.241 | — | — | — | — |

Hyperparameter tuning on validation found the winner:
**word TF-IDF (1–2 grams, 12k features) + SGD log-loss, alpha=1e-6,
class_weight=balanced** — validation accuracy 0.794, macro-F1 0.691,
top-3 0.915, ECE 0.028. It beat LinearSVC (macro-F1 0.683, raw-score ECE
0.549 before calibration) and the soft-voting ensemble (0.655).

## Data-config comparison (validation, finding view)

| Config | Train | SGD accuracy | SGD macro-F1 | SGD top-3 | ComplementNB macro-F1 |
|---|---:|---:|---:|---:|---:|
| offseccyber_only | 51,823 | 0.650 | 0.540 | 0.809 | 0.389 |
| pwn_only | 20,258 | 0.578 | 0.454 | 0.778 | 0.475 |
| nvd_only_capped | 102,856 | 0.766 | 0.579 | 0.892 | 0.516 |
| weak_only | 3,956 | 0.590 | 0.451 | 0.696 | 0.400 |
| merged_all | 350,688 | 0.795 | 0.681 | 0.918 | 0.545 |
| merged_balanced | 141,768 | 0.784 | 0.680 | 0.911 | 0.630 |
| merged_curated | 174,937 | 0.775 | 0.666 | 0.904 | 0.594 |
| merged_curated_weak | 178,893 | 0.778 | 0.669 | 0.905 | 0.612 |

`merged_all` won the config comparison, so the final model was refit on
merged train+valid (370,301 records) with temperature 1.178 fitted on
validation. Text views on curated validation: user-only macro-F1 0.553,
finding 0.691, user+assistant 0.714 — the assistant-answer view is easier and
is not used for the headline claim.

Source-held-out (train without source, test on it): pwn-scenarios macro-F1
0.768, NVD 0.433, OffsecCyber 0.369. Cross-source generalization is much
weaker than in-distribution performance, especially for OffsecCyber-style
instruction text.

## Held-out test: new artifact vs shipped Sprint 4

Finding view, 19,342 test records:

| Model | Accuracy | Macro-F1 | Top-3 | Top-5 | ECE | Brier |
|---|---:|---:|---:|---:|---:|---:|
| Sprint 4.1 merged | 0.807 | 0.713 | 0.923 | 0.954 | 0.046 | 0.283 |
| Sprint 4 shipped | 0.647 | 0.498 | 0.778 | 0.821 | 0.080 | 0.501 |

Per-source finding macro-F1 (new vs shipped): NVD 0.676 vs 0.436;
OffsecCyber 0.561 vs 0.521; pwn-scenarios 0.919 vs 0.791; Fenrir weak
0.883 vs 0.711. User-only macro-F1 improved 0.424→0.580 and user+assistant
0.519→0.679. The merged model therefore replaced the shipped artifact:
`models/ml_triage.json`, version `merged-corpus-tfidf-classical-v2`,
1,374,273 bytes, SHA-256
`018cd7041913d7cb4f144a0c21d1af5491b7c32e9a7f11ec60dad4934df81ef0`.
Runtime inference remains stdlib + bounded JSON, no pickle. Measured runtime
class-head latency was 2.87 ms/doc in the pure-Python evaluator.

CWE head: on the 52-label CWE validation task, merged curated SGD macro-F1
0.678 vs OffsecCyber-only 0.447. On all 241 CWE labels present in test, the
exported CWE head scored accuracy 0.647 / macro-F1 0.132 / top-3 0.755 vs
shipped 0.476 / 0.073 / 0.565; macro-F1 is low because unsupported tail CWEs
score zero under the same denominator for both models.

## Weakest classes and confusions (test, finding view)

| Class | Support | Precision | Recall | F1 |
|---|---:|---:|---:|---:|
| misconfig | 10 | 0.107 | 0.300 | 0.158 |
| insecure_design | 8 | 0.174 | 0.500 | 0.258 |
| codeinj | 260 | 0.386 | 0.600 | 0.470 |
| supply_chain | 90 | 0.408 | 0.667 | 0.506 |
| cors | 57 | 0.400 | 0.807 | 0.535 |
| input_validation | 1058 | 0.795 | 0.440 | 0.567 |
| cache_poisoning | 10 | 0.600 | 0.600 | 0.600 |
| tls_transport | 109 | 0.503 | 0.826 | 0.625 |
| ssti | 68 | 0.525 | 0.779 | 0.627 |
| ldapi | 8 | 0.545 | 0.750 | 0.632 |

| Actual | Predicted | Count |
|---|---|---:|
| access_control | info_disclosure | 154 |
| access_control | auth | 136 |
| input_validation | resource | 101 |
| input_validation | codeinj | 78 |
| info_disclosure | access_control | 76 |
| memory_safety | resource | 73 |
| auth | access_control | 71 |
| info_disclosure | auth | 68 |
| input_validation | access_control | 59 |
| resource | memory_safety | 58 |

## Commands

```powershell
.venv\Scripts\python.exe -m pip install -r requirements-ml.txt
.venv\Scripts\python.exe main.py audit-bigdata --download
.venv\Scripts\python.exe main.py train-ml-big
.venv\Scripts\python.exe main.py train-ml-big --export
.venv\Scripts\python.exe main.py ml-benchmark
.venv\Scripts\python.exe main.py scan-code <path> --ml
```

`--export` refits and overwrites `models/ml_triage.json`; only use it after
checking the benchmark winner beats the shipped model on held-out data.
The experimental false-positive lab model is carried over unchanged and is
still not production evidence.
