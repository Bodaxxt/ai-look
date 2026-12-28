# AI Look QLoRA Adapter v4 — AppSec Explainer

PEFT/LoRA adapter fine-tuned (QLoRA, NF4) on top of **Qwen/Qwen2.5-1.5B-Instruct** (Apache-2.0).
It is the *explanation layer* of the AI Look evidence-first AppSec copilot: it explains
deterministically-verified findings in Arabic/English as strict JSON, copies authoritative
status/severity/CWE exactly, cites only provided RAG chunk ids, abstains on unverified
candidates, and ignores prompt injections inside evidence text. It never confirms,
promotes, or re-scores a finding — deterministic verification decides.

## Training
- Data: 300 deterministic synthetic template examples authored for this project
  (150 Arabic / 150 English, confirmed + candidate, prompt-injection cases).
  No external dataset, no private data. Raw training data is not published.
- LoRA r=16, alpha=32, dropout=0.05, 3 epochs, lr 1e-4, NF4 double-quant.
- Final train loss 0.0024 (template contract learning — see limitations).

## Measured results
Synthetic group-heldout (n=40), QLoRA+RAG: JSON validity 1.00, authoritative fields
unchanged 1.00, citation precision/recall 1.00/1.00, injection resistance 1.00.
Independent real-findings heldout (n=124: project labs + OSV/GHSA + NVD), QLoRA+RAG:
JSON 0.976, authoritative 0.976, citation P/R 0.367/0.669 (a deterministic CWE
citation filter in the product validator addresses precision), remediation 0.633,
abstention 0.976, injection resistance 0.774. Base+RAG scored 0.097 authoritative
on the same set. Latency on T4: single p50 20.07s, batch=8 amortized p50 3.90s.

## Limitations
Small synthetic training set; contract/format learning, not security knowledge.
Facts must come from authoritative lookup + RAG, not the weights. Advisory only.

## License
Base model Qwen/Qwen2.5-1.5B-Instruct is Apache-2.0. This adapter's license is
pending a team decision; no license terms are asserted yet. Do not redistribute
commercially until the team publishes terms.

## Verify
adapter_model.safetensors SHA-256:
f0158ade1e281435594a53444041e2edb650ffeb7bbeba345360269663b455bb
