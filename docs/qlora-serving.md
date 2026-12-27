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
