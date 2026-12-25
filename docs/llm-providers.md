# LLM providers

AI Look treats the LLM as a replaceable explanation layer. The scanner,
deterministic verification, ML advisory fields, authoritative lookup, RAG
citations, and validator keep their existing authority. If a provider is
missing, rate-limited, or returns invalid JSON, report generation falls back
to the deterministic template.

## Default remote profile

The default profile is `groq-qwen`:

- Endpoint: `https://api.groq.com/openai/v1`
- Model: `qwen/qwen3.8-27b`
- Secret: `GROQ_API_KEY` environment variable only
- Reasoning: disabled for faster structured reports

List profiles and check reachability without generating tokens:

```powershell
.venv\Scripts\python.exe main.py llm-profiles
.venv\Scripts\python.exe main.py llm-health --llm-profile groq-qwen
```

Run the full ML/RAG/report pipeline with the remote model:

```powershell
$env:GROQ_API_KEY = "<set through secure entry; never commit it>"
.venv\Scripts\python.exe main.py pipeline-report --input findings.json --ml --language ar --use-llm --llm-profile groq-qwen
```

## Other profiles

- `groq-gpt-oss`: `openai/gpt-oss-120b` on Groq; stronger reasoning, validate Arabic.
- `openrouter-free`: free router; useful fallback, variable model and low limits.
- `huggingface`: Inference Providers router; pay-as-you-go credits required.
- `ollama-cloud`: Ollama Cloud pay-as-you-go OpenAI-compatible endpoint.
- `local-small`: optional local llama.cpp/Ollama-compatible server.
- `kaggle-experiment`: temporary notebook benchmark only, not production API.
- `deterministic`: offline fallback with no LLM call.

Select a profile per command with `--llm-profile`, or set
`AI_LOOK_LLM_PROFILE` in the environment.

## Kaggle

Use `scripts/kaggle_llm_benchmark.py` inside a private Kaggle GPU notebook to
measure Arabic JSON quality and speed or to fine-tune later. Kaggle sessions
and weekly GPU quota are finite, so the project must not depend on a Kaggle
notebook or a public tunnel as its production endpoint.

## Production path

1. Demo/development: Groq Free profile.
2. Higher volume: Groq Developer, OpenRouter paid routing, Hugging Face
   Inference Providers, Ollama Cloud, or a rented GPU running vLLM/llama.cpp.
3. Sensitive/offline work: deterministic fallback or a small local model on
   suitable hardware.
