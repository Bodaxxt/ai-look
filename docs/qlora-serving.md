# QLoRA adapter serving integration

The QLoRA explainer (Qwen2.5-1.5B-Instruct + adapter, v4 synthetic
held-out n=40 — see `docs/ai-system-design-eval-ar.md`) is served behind
one stable, replaceable API contract. The project never imports the
adapter weights directly; it only talks HTTP to whatever serves them.

## Contract (OpenAI-compatible)

```
GET  {AI_LOOK_QLORA_BASE_URL}/models
     -> {"data": [{"id": "<AI_LOOK_QLORA_MODEL>"}, ...]}
POST {AI_LOOK_QLORA_BASE_URL}/chat/completions
     -> {"choices": [{"message": {"content": "<StructuredReport JSON>"}}]}
```

Every response still passes the structured validator + citation
allowlist (`llm_report.validate_structured_report`): status, severity,
CWE and CVSS cannot change, citations must come from the allowlist, and
tool/action keys are forbidden. Invalid JSON or an authority violation
falls through to the next provider instead of failing the report.

## Fallback chain and provenance

Default order when `--use-llm` is given without an explicit profile
(CLI `report` / `pipeline-report`, and `ai_bridge.generate_validated_report`):

1. **QLoRA adapter** — only when configured *and* readiness confirms the
   endpoint actually serves the configured model.
2. **Groq** (`groq-qwen`) — when `GROQ_API_KEY` is present.
3. **Deterministic template** — always available, no network.

An explicit `--llm-profile X` keeps single-provider behaviour (with the
deterministic fallback inside `generate_report`).

Each provider has a circuit breaker (3 consecutive failures → open for
30 s → half-open probe) and its own timeout. Every result carries
provenance: `llm_used`, `generator`, `fallback_reason`, `latency_ms`,
and per-attempt outcomes under `provenance.attempts`.

## Configuration (environment only)

| Variable | Meaning |
|---|---|
| `AI_LOOK_QLORA_BASE_URL` | OpenAI-compatible endpoint, e.g. `http://127.0.0.1:8001/v1`. Setting it is the opt-in. |
| `AI_LOOK_QLORA_MODEL` | Served model id (default `ai-look-qlora-qwen2.5-1.5b`). |
| `AI_LOOK_QLORA_ADAPTER_PATH` | Local adapter dir; if set, `adapter_config.json` + `adapter_model.safetensors` must exist and be non-empty or readiness reports `adapter_weights_missing`. |
| `AI_LOOK_QLORA_TIMEOUT_SECONDS` | Per-request timeout (default 60, clamped 1–600). |
| `AI_LOOK_QLORA_API_KEY_ENV` | Name of the env var holding a bearer key, if the server requires one. The value is never stored in config. |
| `AI_LOOK_GROQ_TIMEOUT_SECONDS` | Optional Groq timeout override. |
| `GROQ_API_KEY` | Groq secret, environment only. |

Health vs readiness (`main.py llm-health`, `llm_serving.serving_status`):
`healthy` means the configuration is coherent; `ready` /
`adapter_present` mean weights exist and the endpoint serves the model.
Reasons when absent: `not_configured`, `adapter_weights_missing`,
`endpoint_unreachable:<Error>`, `model_not_served`, `http_<code>`.

**Honesty rule:** the adapter weights are not in this repository. Until
an endpoint above is configured and readiness says `ready`, there is no
QLoRA serving claim — Groq/deterministic serve, and provenance says why
the adapter was skipped (`adapter_absent:<reason>`).

## Deployment options

| Option | How | Cost / limits | Fit |
|---|---|---|---|
| vLLM on a rented GPU | `vllm serve Qwen/Qwen2.5-1.5B-Instruct --enable-lora --lora-modules ai-look-qlora-qwen2.5-1.5b=<adapter_dir>` | GPU hourly rate; 1.5B model fits small GPUs (T4/L4 class) | Production/demo endpoint; stable URL, bearer key via env |
| llama.cpp local | Merge adapter into base, convert to GGUF, `llama-server` (OpenAI-compatible) | Free; CPU latency high, needs RAM headroom the current laptop (~6.9 GB) does not have for comfortable serving | Offline dev on a stronger machine |
| TGI / custom FastAPI wrapper | Load base+PEFT adapter, expose the two endpoints above | GPU hosting cost; more code to maintain | Only if vLLM is unavailable |
| Hugging Face Inference Endpoints | Deploy base+adapter as a dedicated endpoint | Per-hour endpoint billing | Managed, no server ops |
| Kaggle notebook | Serve inside the session + tunnel | **Not production**: sessions end, weekly GPU quota is finite, no stable endpoint/SLA, tunnel URLs change | Benchmarks and training only — never the serving path |
| Groq (current default) | `groq-qwen` profile | Free tier is organization-level, rate-limited, preview model; paid tiers remove limits | Development/demo now; fallback in the chain |

Recommended path: keep Groq as the live default, rent a small GPU
(vLLM) only when the adapter proves itself on real findings
(hardening item 1), then set `AI_LOOK_QLORA_BASE_URL` — no code change.

## Measured latency + batch configuration (real heldout, 2026-12-28)

QLoRA+RAG on the independent real-findings heldout (n=124, exact v4
adapter, T4 NF4, greedy, cap 220 — `experiments/real_eval/metrics.json`):
authoritative 0.976 vs Base+RAG 0.097; citation precision 0.367 /
recall 0.669 before filtering. Latency: **single-item p50 20.07s /
p95 25.32s**; **batch=8 amortized p50 3.90s / p95 4.12s per item at
identical quality** (batch=16 offline bulk 2.07/2.64s). The model is
decode-bound and prompt-distribution-sensitive: token caps below ~190,
context trimming, short-system prompts, and merged-fp16-from-NF4 all
broke the contract and are rejected.

Configuration consequence:

- Batched/offline serving runs **batch=8**
  (`AI_LOOK_QLORA_BATCH_SIZE`, default 8, exposed in
  `serving_status().latency_guidance`). This is an endpoint-operator
  hint (vLLM continuous batching / `--max-num-seqs`); the client still
  sends one report request at a time and never fakes client-side
  batching.
- Interactive single requests keep the **Groq fallback** (earlier live
  latency 5.5–6.5s; Groq quality on the heldout is not measured — no
  key in the eval kernel) until a faster adapter endpoint (vLLM/AWQ or
  a correct fp16 merge) is measured.
- **Citation CWE filter** (`llm_report.filter_citations_by_cwe`, applied
  in `validate_structured_report` on the serving path and in the
  deterministic report): a citation survives only when the chunk's
  explicit CWE metadata (`cwe_ids` field, else citation/doc/title/MITRE
  URL identifiers — never body text) matches the finding CWE.
  Mismatches drop as `cwe_mismatch`; chunks with no CWE metadata drop
  as `missing_cwe_metadata` (fail-closed, no CWE invented); findings
  without an authoritative CWE are not filtered (allowlist still
  applies). Dropped citations are recorded in
  `result["citation_filter"]["dropped"]` for provenance. On the
  measured heldout this lifts citation precision 0.367 → ~1.0 while
  keeping recall 0.669.
