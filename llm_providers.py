"""Replaceable OpenAI-compatible LLM provider profiles.

Profiles contain endpoints and model names only. Secrets are read from the
environment variable named by each profile and are never stored in config.
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field, replace
from typing import Mapping
from typing import Any, Dict, Iterable, Optional


@dataclass(frozen=True)
class LLMProviderProfile:
    name: str
    base_url: str
    model: str
    api_key_env: Optional[str] = None
    enabled: bool = True
    timeout_seconds: float = 60.0
    extra_payload: Dict[str, Any] = field(default_factory=dict)
    purpose: str = ""
    notes: str = ""

    @property
    def requires_api_key(self) -> bool:
        return self.api_key_env is not None

    def api_key(self) -> Optional[str]:
        if not self.api_key_env:
            return None
        return os.environ.get(self.api_key_env, "").strip() or None

    def public_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "enabled": self.enabled,
            "base_url": self.base_url,
            "model": self.model,
            "api_key_env": self.api_key_env,
            "api_key_present": bool(self.api_key()) if self.requires_api_key else None,
            "timeout_seconds": self.timeout_seconds,
            "purpose": self.purpose,
            "notes": self.notes,
        }


PROFILES: Dict[str, LLMProviderProfile] = {
    "deterministic": LLMProviderProfile(
        name="deterministic",
        base_url="http://127.0.0.1:8080/v1",
        model="none",
        enabled=False,
        purpose="Offline fallback; no LLM call.",
        notes="Always available and authoritative fields remain deterministic.",
    ),
    "local-small": LLMProviderProfile(
        name="local-small",
        base_url="http://127.0.0.1:8080/v1",
        model="qwen3.5-2b-q4_k_m",
        timeout_seconds=300.0,
        purpose="Optional small llama.cpp/Ollama-compatible local server.",
        notes="Not installed by default on Abdallah's low-RAM laptop.",
    ),
    "groq-qwen": LLMProviderProfile(
        name="groq-qwen",
        base_url="https://api.groq.com/openai/v1",
        model="qwen/qwen3.8-27b",
        api_key_env="GROQ_API_KEY",
        timeout_seconds=60.0,
        extra_payload={"reasoning_effort": "none"},
        purpose="Recommended free remote profile for Arabic/English reports.",
        notes="Groq Free limits are organization-level and can change; Qwen is preview on Groq.",
    ),
    "groq-gpt-oss": LLMProviderProfile(
        name="groq-gpt-oss",
        base_url="https://api.groq.com/openai/v1",
        model="openai/gpt-oss-120b",
        api_key_env="GROQ_API_KEY",
        timeout_seconds=60.0,
        extra_payload={"reasoning_effort": "low"},
        purpose="Stronger reasoning/structured-output alternative on Groq Free.",
        notes="Mostly English training; validate Arabic quality before making it default.",
    ),
    "openrouter-free": LLMProviderProfile(
        name="openrouter-free",
        base_url="https://openrouter.ai/api/v1",
        model="openrouter/free",
        api_key_env="OPENROUTER_API_KEY",
        timeout_seconds=90.0,
        purpose="Free-router fallback; model selection can vary by request.",
        notes="Free variants are rate-limited and not a production guarantee.",
    ),
    "huggingface": LLMProviderProfile(
        name="huggingface",
        base_url="https://router.huggingface.co/v1",
        model="openai/gpt-oss-120b:fastest",
        api_key_env="HF_TOKEN",
        timeout_seconds=90.0,
        purpose="Pay-as-you-go Inference Providers router.",
        notes="Free HF accounts have no included Inference Providers credits.",
    ),
    "ollama-cloud": LLMProviderProfile(
        name="ollama-cloud",
        base_url="https://ollama.com/v1",
        model="gpt-oss:120b",
        api_key_env="OLLAMA_API_KEY",
        timeout_seconds=90.0,
        purpose="Low-cost pay-as-you-go Ollama Cloud profile.",
        notes="Cloud usage is billed per token; no free production quota is assumed.",
    ),
    "kaggle-experiment": LLMProviderProfile(
        name="kaggle-experiment",
        base_url="http://127.0.0.1:8000/v1",
        model="Qwen/Qwen3.5-9B",
        timeout_seconds=300.0,
        purpose="Temporary Kaggle GPU notebook experiment/benchmark only.",
        notes="Run the server inside the notebook; Kaggle is not a persistent production API.",
    ),
    "qlora-qwen25-1.5b": LLMProviderProfile(
        name="qlora-qwen25-1.5b",
        base_url="http://127.0.0.1:8001/v1",
        model="ai-look-qlora-qwen2.5-1.5b",
        enabled=False,
        timeout_seconds=300.0,
        purpose="QLoRA adapter (Qwen2.5-1.5B) explainer; first link of the serving chain when an endpoint is configured.",
        notes="v4 synthetic held-out n=40: QLoRA+RAG won the contract test (see docs/ai-system-design-eval-ar.md); weights are NOT in this repo. Disabled until AI_LOOK_QLORA_BASE_URL points at a server actually serving the adapter; see llm_serving.py + docs/qlora-serving.md.",
    ),
}


def list_profiles() -> Iterable[LLMProviderProfile]:
    return PROFILES.values()


def get_profile(name: Optional[str]) -> LLMProviderProfile:
    key = (name or "deterministic").strip().lower()
    try:
        return PROFILES[key]
    except KeyError as exc:
        choices = ", ".join(sorted(PROFILES))
        raise ValueError(f"Unknown LLM profile '{name}'. Choices: {choices}") from exc


def _truthy(value) -> bool:
    return (value or "").strip().lower() in {"1", "true", "yes", "on"}


def resolve_profile(name, environ=None) -> LLMProviderProfile:
    """Profile with environment overrides applied (config/env only).

    QLoRA serving is configured purely through the environment:
    ``AI_LOOK_QLORA_BASE_URL`` (OpenAI-compatible endpoint),
    ``AI_LOOK_QLORA_MODEL``, ``AI_LOOK_QLORA_TIMEOUT_SECONDS`` and
    ``AI_LOOK_QLORA_API_KEY`` (secret value, env only).  Setting the base
    URL is the opt-in that enables the profile.  Groq timeout can be
    tightened with ``AI_LOOK_GROQ_TIMEOUT_SECONDS``.  No secret ever
    enters a profile object or its public dict.
    """
    env = os.environ if environ is None else environ
    profile = get_profile(name)
    if profile.name == "qlora-qwen25-1.5b":
        base_url = (env.get("AI_LOOK_QLORA_BASE_URL") or "").strip()
        model = (env.get("AI_LOOK_QLORA_MODEL") or "").strip()
        timeout_raw = (env.get("AI_LOOK_QLORA_TIMEOUT_SECONDS") or "").strip()
        overrides = {}
        if base_url:
            overrides["base_url"] = base_url.rstrip("/")
            overrides["enabled"] = True
        elif _truthy(env.get("AI_LOOK_QLORA_ENABLED")):
            overrides["enabled"] = True
        if model:
            overrides["model"] = model
        if timeout_raw:
            try:
                overrides["timeout_seconds"] = min(max(float(timeout_raw), 1.0), 600.0)
            except ValueError:
                pass
        # The adapter endpoint may require a bearer key; name the env var,
        # never the value.  Local servers usually need none: only require
        # it when the operator explicitly names a key env var.
        key_env = (env.get("AI_LOOK_QLORA_API_KEY_ENV") or "").strip()
        if key_env:
            overrides["api_key_env"] = key_env
        if overrides:
            profile = replace(profile, **overrides)
    elif profile.name == "groq-qwen":
        timeout_raw = (env.get("AI_LOOK_GROQ_TIMEOUT_SECONDS") or "").strip()
        if timeout_raw:
            try:
                profile = replace(
                    profile,
                    timeout_seconds=min(max(float(timeout_raw), 1.0), 600.0),
                )
            except ValueError:
                pass
    return profile
