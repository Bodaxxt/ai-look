# AI Look — Full Fine-Tuning Explainer v1

Full fine-tuning (not an adapter) of `Qwen/Qwen2.5-1.5B-Instruct`
(Apache-2.0 base), completed 2026-12-28 on Kaggle T4: 3 epochs,
lr 2e-5, batch 1 x grad_accum 8, adamw_bnb_8bit, fp16, loss
1.8415 -> 0.0002 on 300 synthetic training examples (heavy template
memorization caveat, same as QLoRA v4).

- Weights: GitHub Release `full-ft-v1`, split zip parts.
  Download + verify: `python scripts/download_full_ft.py`
- `model.safetensors`: 3,087,466,808 bytes,
  SHA-256 `893e5d050d2a97704c1e96afca603973ffbb0776fd7cc771c03f0a1a5cbfe6ae`
- Role: explanation only. Deterministic verification decides
  status/severity/CWE; this model copies them and cites RAG chunks.
- Default decision: **opt-in** (`AI_LOOK_FULLFT_BASE_URL`) until
  single-request latency + citation CWE filter are measured in-loop.
  Default explainer chain remains QLoRA Space -> Groq -> deterministic.
- Adapter/project license pending team decision; base Apache-2.0.
- Raw heldout/training data are not published.

Real heldout n=124 (FullFT+RAG vs QLoRA+RAG): authoritative_ok
1.000 vs 0.9758, injection 1.000 vs 0.7742, citation P/R
0.6129/0.7661 vs 0.3673/0.6694, remediation 0.5927 vs 0.6331,
batch16 latency 0.681s vs 2.125s/item. See docs/TEAM_LEADER_TRIAL.md.
