# Real Findings Evaluation + Latency (hardening items 1+3)

Independent heldout evaluation of the QLoRA explainer on real findings
(not the synthetic training templates), plus the latency profile that
sets the serving configuration. Full Arabic report:
`docs/next-hardening-sprint-ar.md`; aggregate numbers: `metrics.json`;
dataset composition/licensing: `DATA_CARD.md` + `data_card.json`.

## Headline (n=124, exact v4 adapter, T4 NF4, greedy, cap 220)

| variant | JSON | authoritative | cite P/R/support | remediation | abstain | injection |
|---|---|---|---|---|---|---|
| Base | 0.782 | 0.444 | 0 / 0 / 0 | 0.214 | 0.557 | 0.194 |
| Base+RAG | 0.194 | 0.097 | 0 / 0 / 0 | 0.077 | 0.097 | 0.097 |
| QLoRA | 0.984 | 0.984 | 0 / 0 / — | 0.512 | 0.984 | 0.839 |
| **QLoRA+RAG** | **0.976** | **0.976** | **0.367 / 0.669 / 0.367** | **0.633** | **0.976** | **0.774** |
| merged-fp16+RAG (from NF4) | 0.194 | 0.089 | 0 / 0 / 0 | 0.057 | 0.097 | 0.129 |

Latency (QLoRA+RAG, stratified subset n=24): single-item p50 **20.07s**
/ p95 **25.32s**; batch=8 amortized p50 **3.90s** / p95 **4.12s** per
item at identical quality (batch=16 offline bulk: 2.07/2.64s on
n=124). Token caps < ~190, context trimming, and short-system prompts
all broke the contract and are rejected; merged-fp16 from NF4 is
rejected (authoritative 0.089). Groq quality on this heldout is **not
measured** (no key in the kernel; secrets are forbidden there) — only
its earlier live single-request latency (5.5–6.5s) is known.

Serving consequence (implemented): QLoRA+RAG default for
batched/offline (`AI_LOOK_QLORA_BATCH_SIZE=8`) and contract-critical
work; Groq stays the interactive single-request fallback; deterministic
citation CWE filter (`llm_report.filter_citations_by_cwe`) keeps only
citations whose chunk CWE matches the finding CWE, lifting citation
precision 0.367 → ~1.0 at recall 0.669 (every measured false positive
was CWE-unsupported). See `docs/qlora-serving.md`.

## What is in Git vs private

In Git: `build_dataset.py`, `kaggle_eval.py` (template; `DATA_B64`
placeholder — the heldout is embedded only in the private kernel),
`DATA_CARD.md`, `data_card.json`, `metrics.json` (aggregates only).

**Not in Git** (`.gitignore` enforced):

- Raw heldout `heldout_real.jsonl`: n=124 (project_lab 40 / osv_ghsa
  48 / nvd 36; CONFIRMED 74 / CANDIDATE 28 / SAFE 22), SHA-256
  `e6eaa86d71a3c3ac280fd0159cec5c0f9c9e74a132983b477875936a014ee102`.
  Licensing is internal/mixed (team repo has no LICENSE yet; OSV/GHSA
  per-record; NVD attribution), so it stays private at
  `~/workspace/goals/evidence-first-appsec-copilot/hidden_files/hardening-real-eval/data/heldout_real.jsonl`
  on the Muse workspace until the team licensing decision.
- Adapter weights: exact v4 `adapter_model.safetensors`,
  73,911,112 bytes, SHA-256
  `f0158ade1e281435594a53444041e2edb650ffeb7bbeba345360269663b455bb`,
  private alongside the heldout (`adapter-v4/`); serving takes it via
  `AI_LOOK_QLORA_ADAPTER_PATH`, never from Git.
- Raw OSV/NVD responses and the project snapshot used to rebuild.

## Rebuild / rerun

```powershell
# Needs the private snapshot + raw caches (paths above); writes
# data/heldout_real.jsonl + data/data_card.json locally (git-ignored).
$env:AI_LOOK_REAL_EVAL_SNAPSHOT = "<private project-snapshot path>"
python experiments\real_eval\build_dataset.py
# Eval: embed the heldout into kaggle_eval.py DATA_B64 and run as a
# private Kaggle kernel with the v4 adapter mounted (sha asserted).
```
