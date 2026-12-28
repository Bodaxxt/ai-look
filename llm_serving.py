"""QLoRA adapter serving integration behind a stable OpenAI-compatible API.

Contract (the only surface the project depends on)::

    GET  {base_url}/models            -> {"data": [{"id": "<model>"}, ...]}
    POST {base_url}/chat/completions  -> OpenAI chat-completions JSON with
                                         choices[0].message.content = report JSON

Any server honouring that contract can serve the adapter: vLLM with
``--enable-lora``, llama.cpp with a merged GGUF, TGI, or a small custom
FastAPI wrapper.  Configuration comes from environment variables only
(URL / model / adapter path / timeout); secrets are read from the named
environment variable and never stored in config or returned in status.

Fallback order is fixed: QLoRA adapter -> Groq -> deterministic template.
Every attempt is validated by the same structured validator + citation
allowlist as a single-provider call; invalid JSON or an authority
violation from one provider falls through to the next instead of failing
the report.  Provenance (llm_used / generator / fallback_reason /
latency / per-attempt outcomes) is returned with every result.

Honesty rule: if the adapter weights are not present or the endpoint does
not serve the configured model, readiness says so explicitly
(``adapter_present=False``) and the chain skips straight to Groq.  Nothing
here claims production readiness for weights that do not exist locally.
"""
from __future__ import annotations

import os
import threading
from dataclasses import replace as _dc_replace
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

import httpx

from llm_providers import LLMProviderProfile, get_profile, resolve_profile
from llm_report import OpenAICompatibleLLM, generate_report

QLORA_PROFILE = "qlora-qwen25-1.5b"
GROQ_PROFILE = "groq-qwen"
DEFAULT_CHAIN: Tuple[str, ...] = (QLORA_PROFILE, GROQ_PROFILE)

# Files a PEFT adapter directory must contain to count as "weights present".
ADAPTER_REQUIRED_FILES = ("adapter_config.json", "adapter_model.safetensors")


def _truthy(value: Optional[str]) -> bool:
    return (value or "").strip().lower() in {"1", "true", "yes", "on"}


@dataclass(frozen=True)
class AdapterServingConfig:
    """Env-only serving configuration for the QLoRA adapter endpoint."""

    base_url: Optional[str] = None
    model: str = "ai-look-qlora-qwen2.5-1.5b"
    adapter_path: Optional[str] = None
    timeout_seconds: float = 60.0
    api_key_env: str = "AI_LOOK_QLORA_API_KEY"
    enabled: bool = False
    # Measured on the real heldout (n=124, T4 NF4): single-item
    # QLoRA+RAG p50 20.07s / p95 25.32s; batch=8 amortized
    # p50 3.90s / p95 4.12s per item at identical quality.  Batched /
    # offline serving should therefore run batch=8 (batch=16 offline
    # bulk: 2.07/2.64s); interactive single requests stay on the Groq
    # fallback until a faster adapter endpoint is measured.  This is a
    # serving-side hint for the endpoint operator (vLLM continuous
    # batching / --max-num-seqs); the client still sends one report
    # request at a time and never fakes batching client-side.
    batch_size: int = 8

    @classmethod
    def from_env(cls, environ: Optional[Mapping[str, str]] = None) -> "AdapterServingConfig":
        env = os.environ if environ is None else environ
        base_url = (env.get("AI_LOOK_QLORA_BASE_URL") or "").strip() or None
        timeout_raw = (env.get("AI_LOOK_QLORA_TIMEOUT_SECONDS") or "").strip()
        try:
            timeout = float(timeout_raw) if timeout_raw else 60.0
        except ValueError:
            timeout = 60.0
        timeout = min(max(timeout, 1.0), 600.0)
        try:
            batch_size = int((env.get("AI_LOOK_QLORA_BATCH_SIZE") or "8").strip())
        except ValueError:
            batch_size = 8
        batch_size = min(max(batch_size, 1), 64)
        return cls(
            base_url=base_url.rstrip("/") if base_url else None,
            model=(env.get("AI_LOOK_QLORA_MODEL") or "").strip()
            or "ai-look-qlora-qwen2.5-1.5b",
            adapter_path=(env.get("AI_LOOK_QLORA_ADAPTER_PATH") or "").strip() or None,
            timeout_seconds=timeout,
            api_key_env=(env.get("AI_LOOK_QLORA_API_KEY_ENV") or "").strip()
            or "AI_LOOK_QLORA_API_KEY",
            # Explicit opt-in: configuring an endpoint is the opt-in; the
            # bare flag without a URL is not enough to call anything.
            enabled=bool(base_url) or _truthy(env.get("AI_LOOK_QLORA_ENABLED")),
            batch_size=batch_size,
        )

    def api_key(self, environ: Optional[Mapping[str, str]] = None) -> Optional[str]:
        env = os.environ if environ is None else environ
        return (env.get(self.api_key_env) or "").strip() or None

    def adapter_weights_present(self) -> Optional[bool]:
        """True/False when a path is configured, None when not configured.

        A remote GPU server may hold the weights where this process cannot
        see them, so "no local path configured" is unknown, not absent.
        """
        if not self.adapter_path:
            return None
        root = Path(self.adapter_path)
        return root.is_dir() and all(
            (root / name).is_file() and (root / name).stat().st_size > 0
            for name in ADAPTER_REQUIRED_FILES
        )

    def public_dict(self) -> Dict[str, Any]:
        return {
            "enabled": self.enabled,
            "base_url": self.base_url,
            "model": self.model,
            "adapter_path": self.adapter_path,
            "adapter_weights_present": self.adapter_weights_present(),
            "timeout_seconds": self.timeout_seconds,
            "batch_size": self.batch_size,
            "api_key_env": self.api_key_env,
            "api_key_present": bool(self.api_key()),
        }


def adapter_readiness(
    config: Optional[AdapterServingConfig] = None,
    *,
    environ: Optional[Mapping[str, str]] = None,
    probe: bool = True,
    probe_timeout_seconds: float = 5.0,
    transport: Optional[httpx.BaseTransport] = None,
) -> Dict[str, Any]:
    """Health vs readiness for the adapter endpoint.

    ``healthy``  = configuration is coherent (the process can attempt).
    ``ready``    = weights/endpoint actually serve the configured model.
    ``adapter_present`` distinguishes "weights exist and are served" from
    every absent case, with ``reason`` naming which one it is.
    """
    cfg = config or AdapterServingConfig.from_env()
    weights = cfg.adapter_weights_present()
    result: Dict[str, Any] = {
        "provider": QLORA_PROFILE,
        "healthy": True,
        "ready": False,
        "adapter_present": False,
        "adapter_weights_present": weights,
        "endpoint_reachable": False,
        "model_served": False,
        "status_code": None,
        "reason": None,
        "config": {**cfg.public_dict(),
                   "api_key_present": bool(cfg.api_key(environ))},
    }
    if not cfg.enabled or not cfg.base_url:
        result["reason"] = "not_configured"
        return result
    if weights is False:
        # Configured path has no weights: do not pretend, do not probe a
        # server that cannot be serving this adapter from that path.
        result["reason"] = "adapter_weights_missing"
        return result
    if not probe:
        result["reason"] = "not_probed"
        return result
    headers = {"Accept": "application/json"}
    key = cfg.api_key(environ)
    if key:
        headers["Authorization"] = f"Bearer {key}"
    try:
        with httpx.Client(
            timeout=min(probe_timeout_seconds, cfg.timeout_seconds),
            trust_env=False,
            headers=headers,
            transport=transport,
        ) as client:
            response = client.get(f"{cfg.base_url}/models")
        result["status_code"] = response.status_code
        result["endpoint_reachable"] = response.status_code < 500
        if response.status_code >= 400:
            result["reason"] = f"http_{response.status_code}"
            return result
        try:
            payload = response.json()
        except ValueError:
            result["reason"] = "models_response_not_json"
            return result
        served = {
            str(row.get("id"))
            for row in (payload.get("data") or [])
            if isinstance(row, dict) and row.get("id")
        }
        result["model_served"] = cfg.model in served
        if not result["model_served"]:
            result["reason"] = "model_not_served"
            return result
    except Exception as exc:  # readiness output must stay secret-free
        result["reason"] = f"endpoint_unreachable:{type(exc).__name__}"
        return result
    result["ready"] = True
    result["adapter_present"] = True
    result["reason"] = "ready"
    return result


class CircuitBreaker:
    """Per-provider breaker: open after N consecutive failures, half-open
    probe after the cooldown.  Thread-safe; clock injectable for tests."""

    def __init__(
        self,
        *,
        failure_threshold: int = 3,
        cooldown_seconds: float = 30.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.failure_threshold = max(1, int(failure_threshold))
        self.cooldown_seconds = max(0.0, float(cooldown_seconds))
        self._clock = clock
        self._lock = threading.Lock()
        self._consecutive_failures = 0
        self._opened_at: Optional[float] = None

    def allow(self) -> bool:
        with self._lock:
            if self._opened_at is None:
                return True
            if self._clock() - self._opened_at >= self.cooldown_seconds:
                # Half-open: let one probe through; failure re-opens below.
                self._opened_at = None
                self._consecutive_failures = self.failure_threshold - 1
                return True
            return False

    def record_success(self) -> None:
        with self._lock:
            self._consecutive_failures = 0
            self._opened_at = None

    def record_failure(self) -> None:
        with self._lock:
            self._consecutive_failures += 1
            if self._consecutive_failures >= self.failure_threshold:
                self._opened_at = self._clock()

    def snapshot(self) -> Dict[str, Any]:
        with self._lock:
            state = "open" if self._opened_at is not None else "closed"
            return {
                "state": state,
                "consecutive_failures": self._consecutive_failures,
                "failure_threshold": self.failure_threshold,
                "cooldown_seconds": self.cooldown_seconds,
            }


@dataclass
class ProviderSlot:
    """One chain link: a named LLM client plus its breaker and skip reason."""

    name: str
    llm: Optional[OpenAICompatibleLLM]
    skip_reason: Optional[str] = None
    breaker: CircuitBreaker = field(default_factory=CircuitBreaker)

    @property
    def usable(self) -> bool:
        return self.llm is not None and self.llm.enabled and self.skip_reason is None


class ExplainerChain:
    """Ordered QLoRA -> Groq -> deterministic report generation.

    Each provider attempt goes through the full structured validator and
    citation allowlist (``generate_report``); a provider that errors,
    times out, returns invalid JSON, or violates authority is recorded in
    provenance and the next provider is tried.  The deterministic template
    is always the final, guaranteed result.
    """

    def __init__(self, slots: Sequence[ProviderSlot], *, batch_size: int = 8) -> None:
        self.slots = list(slots)
        # Serving-side hint from the active preset/config; does not change
        # client behaviour or accuracy.
        self.batch_size = min(max(int(batch_size), 1), 64)

    @property
    def enabled(self) -> bool:
        return any(slot.usable for slot in self.slots)

    def status(self) -> Dict[str, Any]:
        return {
            "chain": [slot.name for slot in self.slots] + ["deterministic"],
            "batch_size": self.batch_size,
            "providers": [
                {
                    "name": slot.name,
                    "usable": slot.usable,
                    "skip_reason": slot.skip_reason,
                    "model": slot.llm.model if slot.llm else None,
                    "circuit_breaker": slot.breaker.snapshot(),
                }
                for slot in self.slots
            ],
        }

    def generate(
        self,
        *,
        findings: List[Dict[str, Any]],
        coverage: Optional[List[Dict[str, Any]]] = None,
        enrichment: Optional[Dict[str, Any]] = None,
        rag_results: Optional[List[Dict[str, Any]]] = None,
        language: str = "en",
        audience: str = "technical",
    ) -> Dict[str, Any]:
        started = time.perf_counter()
        attempts: List[Dict[str, Any]] = []
        fallback_reasons: List[str] = []
        for slot in self.slots:
            if not slot.usable:
                reason = slot.skip_reason or "disabled"
                attempts.append({"provider": slot.name, "outcome": "skipped",
                                 "reason": reason, "latency_ms": 0.0})
                fallback_reasons.append(f"{slot.name}:{reason}")
                continue
            if not slot.breaker.allow():
                attempts.append({"provider": slot.name, "outcome": "skipped",
                                 "reason": "circuit_open", "latency_ms": 0.0})
                fallback_reasons.append(f"{slot.name}:circuit_open")
                continue
            attempt_started = time.perf_counter()
            result = generate_report(
                findings=findings, coverage=coverage, enrichment=enrichment,
                rag_results=rag_results, language=language, audience=audience,
                llm=slot.llm,
            )
            latency_ms = round((time.perf_counter() - attempt_started) * 1000, 3)
            if result.get("llm_used"):
                slot.breaker.record_success()
                attempts.append({"provider": slot.name, "outcome": "used",
                                 "reason": None, "latency_ms": latency_ms})
                result["provenance"] = {
                    "llm_used": True,
                    "generator": result.get("generator"),
                    "provider": slot.name,
                    "fallback_reason": "; ".join(fallback_reasons) or None,
                    "latency_ms": round((time.perf_counter() - started) * 1000, 3),
                    "attempts": attempts,
                    "batch_size": self.batch_size,
                }
                result["fallback_reason"] = result["provenance"]["fallback_reason"]
                result["latency_ms"] = result["provenance"]["latency_ms"]
                return result
            reason = str(result.get("validation_error") or "llm_not_used")
            slot.breaker.record_failure()
            attempts.append({"provider": slot.name, "outcome": "failed",
                             "reason": reason, "latency_ms": latency_ms})
            fallback_reasons.append(f"{slot.name}:{reason}")
        result = generate_report(
            findings=findings, coverage=coverage, enrichment=enrichment,
            rag_results=rag_results, language=language, audience=audience,
            llm=None,
        )
        latency_ms = round((time.perf_counter() - started) * 1000, 3)
        result["generator"] = "deterministic-template-fallback"
        result["provenance"] = {
            "llm_used": False,
            "generator": result["generator"],
            "provider": "deterministic",
            "fallback_reason": "; ".join(fallback_reasons) or "no_provider_configured",
            "latency_ms": latency_ms,
            "attempts": attempts,
            "batch_size": self.batch_size,
        }
        result["fallback_reason"] = result["provenance"]["fallback_reason"]
        result["latency_ms"] = latency_ms
        return result


def _slot_from_profile(
    profile: LLMProviderProfile,
    *,
    environ: Optional[Mapping[str, str]] = None,
    trust_env: bool = False,
    proxy: Optional[str] = None,
    transport: Optional[Callable[[Dict[str, Any]], Dict[str, Any]]] = None,
    breaker: Optional[CircuitBreaker] = None,
) -> ProviderSlot:
    if not profile.enabled:
        return ProviderSlot(profile.name, None, skip_reason="disabled",
                            breaker=breaker or CircuitBreaker())
    env = os.environ if environ is None else environ
    api_key = (env.get(profile.api_key_env) or "").strip() or None \
        if profile.api_key_env else None
    if profile.requires_api_key and not api_key:
        return ProviderSlot(profile.name, None, skip_reason="api_key_missing",
                            breaker=breaker or CircuitBreaker())
    llm = OpenAICompatibleLLM(
        enabled=True,
        base_url=profile.base_url,
        model=profile.model,
        timeout=profile.timeout_seconds,
        trust_env=trust_env,
        proxy=proxy,
        api_key=api_key,
        provider=profile.name,
        extra_payload=dict(profile.extra_payload),
        transport=transport,
    )
    return ProviderSlot(profile.name, llm, breaker=breaker or CircuitBreaker())


def build_explainer_chain(
    *,
    environ: Optional[Mapping[str, str]] = None,
    trust_env: bool = False,
    proxy: Optional[str] = None,
    probe_adapter: bool = True,
    transports: Optional[Mapping[str, Callable[[Dict[str, Any]], Dict[str, Any]]]] = None,
    breakers: Optional[Mapping[str, CircuitBreaker]] = None,
    batch_size: Optional[int] = None,
) -> ExplainerChain:
    """Build the default QLoRA -> Groq chain from env + profiles.

    The QLoRA slot is only usable when an endpoint is configured AND
    readiness confirms the adapter model is actually served (or, with
    ``probe_adapter=False``, when weights are present locally).  Otherwise
    it is skipped with an explicit reason and Groq serves directly.
    """
    env = os.environ if environ is None else environ
    transports = transports or {}
    breakers = breakers or {}
    slots: List[ProviderSlot] = []

    cfg = AdapterServingConfig.from_env(env)
    if batch_size is not None:
        cfg = _dc_replace(cfg, batch_size=min(max(int(batch_size), 1), 64))
    readiness = adapter_readiness(cfg, environ=env, probe=probe_adapter)
    if readiness["ready"] or (
        not probe_adapter and cfg.enabled and cfg.base_url
        and cfg.adapter_weights_present() is not False
    ):
        profile = resolve_profile(QLORA_PROFILE, env)
        slots.append(_slot_from_profile(
            profile, environ=env, trust_env=trust_env, proxy=proxy,
            transport=transports.get(QLORA_PROFILE),
            breaker=breakers.get(QLORA_PROFILE),
        ))
    else:
        slots.append(ProviderSlot(
            QLORA_PROFILE, None,
            skip_reason=f"adapter_absent:{readiness['reason']}",
            breaker=breakers.get(QLORA_PROFILE) or CircuitBreaker(),
        ))

    groq = resolve_profile(GROQ_PROFILE, env)
    slots.append(_slot_from_profile(
        groq, environ=env, trust_env=trust_env, proxy=proxy,
        transport=transports.get(GROQ_PROFILE),
        breaker=breakers.get(GROQ_PROFILE),
    ))
    return ExplainerChain(slots, batch_size=cfg.batch_size)


def serving_status(
    environ: Optional[Mapping[str, str]] = None,
    *,
    probe: bool = True,
    batch_size: Optional[int] = None,
) -> Dict[str, Any]:
    """Secret-free health/readiness snapshot for CLI/API surfaces."""
    env = os.environ if environ is None else environ
    cfg = AdapterServingConfig.from_env(env)
    if batch_size is not None:
        cfg = _dc_replace(cfg, batch_size=min(max(int(batch_size), 1), 64))
    readiness = adapter_readiness(cfg, environ=env, probe=probe)
    groq = resolve_profile(GROQ_PROFILE, env)
    return {
        "chain": [QLORA_PROFILE, GROQ_PROFILE, "deterministic"],
        "qlora": readiness,
        "groq": {
            "provider": GROQ_PROFILE,
            "model": groq.model,
            "base_url": groq.base_url,
            "api_key_present": bool((env.get(groq.api_key_env) or "").strip())
            if groq.requires_api_key and groq.api_key_env else None,
            "timeout_seconds": groq.timeout_seconds,
        },
        "deterministic_fallback": True,
        "validator": "structured_report+citation_allowlist+citation_cwe_filter",
        "latency_guidance": {
            "qlora_single_item_p50_s": 20.07,
            "qlora_single_item_p95_s": 25.32,
            "qlora_batch8_amortized_p50_s": 3.90,
            "qlora_batch8_amortized_p95_s": 4.12,
            "recommended_batch_size": cfg.batch_size,
            "interactive_single_request": "groq fallback until a faster adapter endpoint is measured",
            "source": "real heldout n=124, T4 NF4 (experiments/real_eval/metrics.json)",
        },
        "production_claim": (
            "adapter served by configured endpoint"
            if readiness["adapter_present"]
            else "no adapter weights served; Groq/deterministic only"
        ),
    }
