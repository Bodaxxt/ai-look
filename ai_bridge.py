"""Bridge Abdallah's real LLM profiles into Hamza's provider router.

Hamza built ModelProviderManager/ModelRouter/multi-agent orchestration;
Abdallah built llm_providers (Groq Qwen live-proven), ML, RAG and the
validated report generator. This module registers the real profiles into
the manager (secret read from env, stored only in the encrypted vault),
so planner/specialists/critic can route to Groq Qwen, while report
generation keeps the structured validator + citation allowlist and
deterministic fallback. LLM remains opt-in: registration alone enables
nothing; a model must pass test_connection before it can be enabled.
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional, Sequence

from llm_providers import get_profile, list_profiles, resolve_profile

# Profiles that are real remote/local endpoints worth routing to.
ROUTABLE_PROFILES = ("groq-qwen", "groq-gpt-oss", "openrouter-free",
                     "huggingface", "ollama-cloud", "local-small")


async def register_llm_profiles(
    manager: Any,
    *,
    names: Sequence[str] = ROUTABLE_PROFILES,
    test: bool = False,
    enable_tested: bool = False,
    default: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """Register llm_providers profiles into ModelProviderManager.

    Secrets come from the profile's env var and go only into the manager's
    encrypted secret store. With test=False nothing is called over the
    network and models stay disabled (manager gate). Returns public status
    rows without any secret material.
    """
    from adapters.shared.ai.models import ProviderCategory, ProviderProtocol

    rows: List[Dict[str, Any]] = []
    for name in names:
        profile = get_profile(name)
        existing = manager.get_model(profile.name)
        if existing is None:
            await manager.register_model(
                model_id=profile.name,
                provider_name=profile.name.split("-")[0],
                category=ProviderCategory.OPENAI_COMPATIBLE,
                protocol=ProviderProtocol.OPENAI_CHAT,
                endpoint=profile.base_url,
                model_identifier=profile.model,
                api_key=profile.api_key(),
                context_window_tokens=131072 if profile.name.startswith("groq") else 32768,
                max_output_tokens=4096,
                timeout_seconds=profile.timeout_seconds,
                parameters=dict(profile.extra_payload),
            )
        row: Dict[str, Any] = {
            "model_id": profile.name,
            "model": profile.model,
            "endpoint": profile.base_url,
            "api_key_env": profile.api_key_env,
            "api_key_present": bool(profile.api_key()) if profile.requires_api_key else None,
            "registered": True,
            "tested": None,
            "enabled": False,
        }
        if test:
            ok, message = await manager.test_connection(profile.name)
            row["tested"] = bool(ok)
            row["test_message"] = str(message)[:200]
            if ok and enable_tested:
                await manager.set_enabled(profile.name, True)
                row["enabled"] = True
        rows.append(row)
    if default:
        await manager.set_default_model(default)
    return rows


def llm_status() -> Dict[str, Any]:
    """Public, secret-safe status of every LLM profile + serving chain."""
    from llm_serving import serving_status

    return {
        "profiles": [resolve_profile(p.name).public_dict() for p in list_profiles()],
        "default_profile": "groq-qwen",
        "llm_opt_in": True,
        "deterministic_fallback": True,
        "validator": "structured_report+citation_allowlist",
        "serving": serving_status(),
    }


def generate_validated_report(
    findings: Sequence[Dict[str, Any]],
    *,
    coverage: Optional[Sequence[Dict[str, Any]]] = None,
    language: str = "en",
    audience: str = "technical",
    use_llm: bool = False,
    llm_profile: Optional[str] = None,
    enricher: Any = None,
    batch_size: Optional[int] = None,
) -> Dict[str, Any]:
    """ML→RAG→lookup→validated report; LLM only when explicitly requested."""
    from enrichment import default_enricher
    from llm_report import OpenAICompatibleLLM
    from ml_rag_pipeline import run_ml_rag_pipeline

    enricher = enricher or default_enricher()
    llm = OpenAICompatibleLLM(enabled=False)
    llm_chain = None
    profile_name = None
    if use_llm and not llm_profile:
        # Default: ordered QLoRA -> Groq -> deterministic serving chain.
        # The QLoRA link is skipped with an explicit reason until an
        # adapter endpoint is configured and actually serving.
        from llm_serving import build_explainer_chain

        llm_chain = build_explainer_chain(batch_size=batch_size)
        profile_name = "chain:qlora-qwen25-1.5b>groq-qwen>deterministic"
    elif use_llm:
        profile = resolve_profile(llm_profile)
        profile_name = profile.name
        llm = OpenAICompatibleLLM(
            enabled=bool(profile.enabled and (profile.api_key() or not profile.requires_api_key)),
            base_url=profile.base_url,
            model=profile.model,
            api_key=profile.api_key(),
            extra_payload=dict(profile.extra_payload),
            provider=profile.name,
            timeout=profile.timeout_seconds,
        )
    result = run_ml_rag_pipeline(
        list(findings),
        coverage=list(coverage or []),
        rag_index=enricher.rag,
        knowledge=enricher.knowledge,
        llm=llm,
        llm_chain=llm_chain,
        ml_triage=enricher.ml,
        use_ml=enricher.ml is not None,
        use_rag=enricher.rag is not None,
        enrich=enricher.knowledge is not None,
        language=language,
        audience=audience,
        top_k=enricher.options.top_k,
    )
    # Normalize the nested generate_report envelope for API/dashboard:
    # top-level report + llm_used/generator, pipeline findings preserved.
    envelope = result.get("report") or {}
    if isinstance(envelope, dict) and "report" in envelope:
        result["report"] = envelope.get("report") or {}
        result["generator"] = envelope.get("generator")
        result["llm_used"] = bool(envelope.get("llm_used"))
        result["validation_error"] = envelope.get("validation_error")
        result["fallback_reason"] = envelope.get("fallback_reason")
        result["latency_ms"] = envelope.get("latency_ms")
        result["provenance"] = envelope.get("provenance")
        result["injection_flags"] = envelope.get("injection_flags") or []
        result["citation_filter"] = envelope.get("citation_filter") or {"dropped": []}
    result.setdefault("citation_filter", {"dropped": []})
    result["batch_size"] = batch_size
    result["llm_profile"] = profile_name
    result["llm_requested"] = bool(use_llm)
    return result
