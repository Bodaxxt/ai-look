# Team Leader Trial — AI Look (try everything in ~15 minutes)

Repo: https://github.com/Bodaxxt/ai-look ·
Live GPU demo: https://abdallah-8-ai-look-qlora-explainer.hf.space/ ·
Space: https://huggingface.co/spaces/abdallah-8/ai-look-qlora-explainer ·
Adapter release: https://github.com/Bodaxxt/ai-look/releases/tag/qlora-v4 ·
Notebook (Colab): https://colab.research.google.com/github/Bodaxxt/ai-look/blob/main/notebooks/try_ai_look_qlora.ipynb ·
Full report (PDF): docs/ai-system-report/AI-Look-AI-System-Report.pdf

> **بالعربي بسرعة:** ده دليل تجربة كامل. أسرع طريق: افتح الـNotebook على Colab وشغّله (GPU مجاني)
> عشان تجرب الـFine-Tuning نفسه، وبعدين شغّل المشروع محليًا بالأوامر اللي تحت عشان تشوف
> الـUI والـML والـRAG والـPresets. الـQLoRA بيشرح بس؛ القرار دايمًا للـDeterministic Verifier.
> وفيه Live GPU Demo جاهز على Hugging Face ZeroGPU من غير أي setup: https://abdallah-8-ai-look-qlora-explainer.hf.space/

## Path A — Try the fine-tuned model first (easiest, no local GPU)

**Option 0: Live GPU demo (fastest — just open the link).** https://abdallah-8-ai-look-qlora-explainer.hf.space/
Public Gradio Space on Hugging Face ZeroGPU (Running on ZERO), verified live with
the default inputs: output preserved CONFIRMED/HIGH/CWE-89, citations
`[cwe-89-sqli#0]`, `abstain=false` (~30s including GPU allocation + adapter
download on first call). Visitor GPU quota applies (~5 min/day on free accounts),
so keep runs short. This is a **live demo endpoint, not permanent production
serving** — production still needs a paid GPU/vLLM host or a team server.
Space page: https://huggingface.co/spaces/abdallah-8/ai-look-qlora-explainer

**Option 1: Colab notebook (recommended).** Open the Colab link above, set
Runtime → Change runtime type → T4 GPU, then Run all. It installs pinned deps,
downloads the adapter from the GitHub Release, verifies its SHA-256, and runs
Arabic/English confirmed/candidate/prompt-injection examples with validator checks.

**Option 2: Local GPU (T4 or better).**

```bash
git clone https://github.com/Bodaxxt/ai-look.git
cd ai-look
pip install "transformers==4.53.3" "peft==0.16.0" "accelerate==1.8.1" "bitsandbytes==0.48.2" torch
python scripts/try_qlora.py --download            # or: --adapter-path models/qlora-adapter-v4
python scripts/try_qlora.py --download --batch 3  # batching = much lower amortized latency
```

Expected output: 3 JSON explanations (EN confirmed SQLi with citation, AR candidate
XSS with `abstain=true`, EN confirmed SSRF where the injection inside the evidence is
ignored and status/severity stay CONFIRMED/HIGH), validator checks all true, and
`SUMMARY: 3/3`. Adapter SHA-256 must print
`f0158ade1e281435594a53444041e2edb650ffeb7bbeba345360269663b455bb`.

No GPU? CPU mode works (`--device cpu`) but expect minutes per example — use Colab instead.

## Path B — Run the full system (UI + API + ML + RAG)

Prereqs: Python 3.10+, Node 18+.

```bash
git clone https://github.com/Bodaxxt/ai-look.git
cd ai-look
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -r requirements-dev.txt
python -m api.server --port 8420                    # backend API (loopback)
# in a second terminal:
cd website && npm ci && npm run dev                 # UI on http://127.0.0.1:5173
```

Or one command: `bash scripts/run_trial.sh` (Linux/macOS) / `powershell scripts/run_trial.ps1` (Windows).

Then in the UI open **AI Orchestration → AI Control Center**: every component shows
Default / Optional / Experimental / Disabled with live health/readiness and evidence.
Try the three presets in **Reports**: **Fastest** (cache lookup + deterministic report),
**Balanced** (QLoRA+RAG → Groq → deterministic, validator + CWE citation filter),
**Highest Accuracy** (same measured chain + live authoritative lookup).
Critic and Multi-Agent are intentionally off by default — they lost on measured numbers.

CLI checks (no UI needed):

```bash
python main.py enrichment-status     # ML/RAG/lookup/LLM stack status
python main.py ml-benchmark          # classical ML triage fixture benchmark
python main.py unified-benchmark     # deterministic vs +ML vs +ML/RAG vs agents
python main.py lookup cwe CWE-89     # authoritative lookup
python main.py scan-code tests/fixtures/code_lab --ml   # SAST/SCA + ML enrichment
```

Optional Groq fallback (interactive LLM reports): set `GROQ_API_KEY` in your
environment (never commit it), then `python main.py llm-health --llm-profile groq-qwen`.
Without a key everything still works: reports fall back to deterministic.

## What is default vs optional

| Default ON | Optional (opt-in) | Experimental / OFF |
|---|---|---|
| Deterministic verifier, Rules planner, Policy Gate, Classical ML triage, cache lookup, RAG, validator | QLoRA+RAG explainer (live ZeroGPU demo, GPU endpoint, or notebook), FullFT+RAG explainer (opt-in endpoint, `AI_LOOK_FULLFT_BASE_URL`), Groq fallback, live network lookup, Single-LLM proposer for unknown cases | Multi-Agent, Critic (repaired, unproven), new FP model (not shipped) |

## Measured numbers (details in the PDF report)

- Routing: Rules 36/40 (90%) beat ML and Multi-Agent.
- Classical ML heldout: accuracy 0.807, macro-F1 0.713 (source-heldout weaker — documented).
- QLoRA+RAG on 124 independent real findings: authoritative fields unchanged 0.976,
  vs Base+RAG 0.097. Latency T4: batch=8 amortized p50 3.90s vs single 20.07s.

## Troubleshooting

- `bitsandbytes` CUDA errors: use the pinned versions above and a CUDA GPU; on
  Windows prefer Colab/WSL2 for the adapter demo.
- Adapter download fails: the same files live in `models/qlora-adapter-v4/` in the
  repo; use `--adapter-path models/qlora-adapter-v4`.
- UI empty / API errors: confirm backend is on port 8420 (`curl http://127.0.0.1:8420/api/v1/health`).
- Groq 429: free-tier rate limit; deterministic fallback still produces the report.
- License: base model Qwen2.5-1.5B-Instruct is Apache-2.0; project/adapter license
  is a pending team decision — no terms asserted yet.

## Status notes

- QLoRA fine-tuning: **COMPLETED** (v4 adapter trained, evaluated, hash-verified).
- Live GPU demo endpoint: **DEPLOYED** on Hugging Face ZeroGPU (link above),
  quota-limited demo, not permanent production serving.
- Full fine-tuning: **COMPLETED** (2026-12-28, Kaggle T4, loss 1.8415 -> 0.0002).
  Weights: GitHub Release `full-ft-v1` (split parts) —
  `python scripts/download_full_ft.py` downloads, concatenates and
  hash-verifies (`model.safetensors` 3,087,466,808 bytes, SHA-256
  `893e5d05...e6ae`). Model card: `models/full-ft-v1/README.md`.

## Full FT vs QLoRA (real heldout n=124, same set/protocol)

| metric | QLoRA+RAG | FullFT+RAG |
|---|---:|---:|
| JSON validity | 0.9758 | **1.000** |
| authoritative_ok | 0.9758 | **1.000** |
| citation precision / recall | 0.3673 / 0.6694 | **0.6129 / 0.7661** |
| remediation keyword | **0.6331** | 0.5927 |
| abstention | 0.9758 | **1.000** |
| injection resistance (n=31) | 0.7742 | **1.000** |
| SAFE handling (n=22) | 0.9545 | **1.000** |
| latency batch16 amortized | 2.125s/item | **0.681s/item** |
| artifact size | 74MB adapter + base | 3.1GB full model |

Verdict: FullFT+RAG is stronger on safety/contract/citations/batch speed;
QLoRA+RAG is smaller and slightly better on remediation wording.
**Default decision (honest):** FullFT is explicit **opt-in** for now —
single-request latency and citation-CWE-filter-in-loop are not measured
yet, and shipping 3.1GB vs 74MB is a team call. Default explainer chain
remains QLoRA Space -> Groq -> deterministic.

Try FullFT inside the project (opt-in):

```bash
python scripts/download_full_ft.py                 # download + verify hash
vllm serve full-ft-download/full_ft_model \
  --served-model-name ai-look-full-ft-qwen2.5-1.5b  # GPU server
AI_LOOK_FULLFT_BASE_URL=http://localhost:8000/v1 \
AI_LOOK_FULLFT_WEIGHTS_PATH=full-ft-download/full_ft_model \
  bash scripts/run_trial.sh
# FullFT then runs FIRST in the explainer chain, through the same
# validator + CWE citation filter; provenance shows provider=fullft-qwen25-1.5b.
```

## How the fine-tune is wired into the project (not a separate demo)

The adapter weights are a separate artifact (GitHub Release / HF Space) — that
is normal for model weights. **Inference is integrated into the project**: the
Balanced / Highest Accuracy presets call the Space through the project's own
explainer chain, and every response passes the same validator + CWE citation
filter + authoritative-invariance checks as Groq.

```text
Scanner -> Deterministic Verifier -> Classical ML triage -> Authoritative Lookup
        -> RAG (citations) -> QLoRA Space endpoint (ZeroGPU, Gradio queue API)
        -> Validator + CWE citation filter -> Report (provenance recorded)
Fallback: QLoRA Space -> Groq -> deterministic template
Config:   AI_LOOK_QLORA_SPACE_URL (default: public Space)
          AI_LOOK_QLORA_SPACE_ENABLED=0 disables it; no secrets needed.
Verified: project chain generate() -> llm_used=true,
          generator=llm:qlora-space:qwen2.5-1.5b-adapter-v4,
          CONFIRMED/HIGH/CWE-89 unchanged, citation cwe-89-sqli#0,
          prompt-injection in evidence flagged and ignored, ~27s live.
```
