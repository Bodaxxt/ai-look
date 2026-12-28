"""AI Control Center: real runtime presets + honest component states.

A preset is not a label. Applying one mutates the live service state:
the enricher's authoritative-lookup mode (cache vs network) and the
report-generation defaults (deterministic vs the QLoRA -> Groq ->
deterministic explainer chain, plus the serving batch-size hint that is
threaded into the adapter serving config object).

Presets never enable multi-agent or the critic: both stay experimental
and disabled until their own opt-in + live calibration win on numbers
(see evidence strings below, from docs/ai-system-design-eval-ar.md and
docs/next-hardening-sprint-ar.md).
"""
from __future__ import annotations

import os
from typing import Any, Dict, List, Optional

PRESET_IDS = ("fastest", "balanced", "highest_accuracy")
DEFAULT_PRESET = "fastest"  # matches pre-preset behaviour: cache lookup, deterministic report default

_CHAIN = ["qlora-qwen25-1.5b", "qlora-space", "groq-qwen", "deterministic"]

PRESETS: Dict[str, Dict[str, Any]] = {
    "fastest": {
        "preset": "fastest",
        "name": "Fastest",
        "lookup_mode": "cache",
        "report": {"use_llm": False, "llm_profile": None, "chain": ["deterministic"]},
        "batch_size": 8,
        "summary": (
            "Deterministic template report, cache-only authoritative lookup, "
            "no LLM call and no network egress. ML triage + RAG enrichment still run."
        ),
        "warnings": [
            "No LLM explanation: report text is the deterministic template.",
            "Cache-only lookup can miss or serve stale authoritative facts.",
        ],
    },
    "balanced": {
        "preset": "balanced",
        "name": "Balanced",
        "lookup_mode": "cache",
        "report": {"use_llm": True, "llm_profile": None, "chain": list(_CHAIN)},
        "batch_size": 8,
        "summary": (
            "Single-LLM explainer chain QLoRA endpoint -> QLoRA Space (ZeroGPU) -> Groq -> "
            "deterministic, cache-only lookup. Every attempt passes the structured "
            "validator + citation allowlist + CWE citation filter."
        ),
        "warnings": [
            "QLoRA runs inside the project via the public ZeroGPU Space endpoint by default (AI_LOOK_QLORA_SPACE_URL; disable with AI_LOOK_QLORA_SPACE_ENABLED=0). Visitor GPU quota is limited; Groq/deterministic fall back on quota/queue failure.",
            "Cache-only lookup can miss or serve stale authoritative facts.",
            "Batch size is a serving-side hint (vLLM continuous batching); the client still sends one report request at a time.",
        ],
    },
    "highest_accuracy": {
        "preset": "highest_accuracy",
        "name": "Highest accuracy",
        "lookup_mode": "network",
        "report": {"use_llm": True, "llm_profile": None, "chain": list(_CHAIN)},
        "batch_size": 8,
        "summary": (
            "Same validated explainer chain as Balanced, plus live network "
            "authoritative lookup (CVE/CWE/KEV/EPSS/OSV) for identifiers already "
            "on the finding, so facts are fresh instead of cache-bound."
        ),
        "warnings": [
            "Network lookup is slower and makes outbound calls to authoritative sources for explicit finding identifiers only (never ML-suggested or evidence-mined ids).",
            "Batch=8 does not change accuracy: measured identical quality vs single-item (p50 3.90s/item amortized vs 20.07s single, real heldout n=124). It is a latency choice, not an accuracy knob.",
            "QLoRA runs inside the project via the public ZeroGPU Space endpoint by default (AI_LOOK_QLORA_SPACE_URL; disable with AI_LOOK_QLORA_SPACE_ENABLED=0). Visitor GPU quota is limited; Groq/deterministic fall back on quota/queue failure.",
        ],
    },
}


def preset_config(preset: str) -> Dict[str, Any]:
    cfg = PRESETS.get(preset)
    if cfg is None:
        raise ValueError(f"unknown preset: {preset}")
    # Deep-enough copy so callers cannot mutate the catalogue.
    return {
        **cfg,
        "report": {**cfg["report"], "chain": list(cfg["report"]["chain"])},
        "warnings": list(cfg["warnings"]),
    }


def _last_run_label(last_run: Any) -> str:
    if isinstance(last_run, dict):
        return str(last_run.get("finished_at") or last_run.get("started_at") or "never")
    return str(last_run or "never")


def _component(
    cid: str,
    name: str,
    state: str,
    enabled: bool,
    health: str,
    detail: str,
    enable_steps: Optional[List[str]] = None,
    evidence: Optional[str] = None,
) -> Dict[str, Any]:
    return {
        "id": cid,
        "name": name,
        "state": state,  # default | optional | experimental | disabled | unavailable
        "enabled": bool(enabled),
        "health": health,
        "readiness": health,
        "detail": detail,
        "enable_steps": enable_steps or [],
        "evidence": evidence,
    }


def build_components(
    *,
    preset: str,
    enrichment: Dict[str, Any],
    knowledge: Dict[str, Any],
    llm: Dict[str, Any],
    license_present: bool,
    critic_env_enabled: Optional[bool] = None,
) -> List[Dict[str, Any]]:
    """Component rows from real stack status; no secrets, no invented health."""
    cfg = preset_config(preset)
    serving = (llm or {}).get("serving") or {}
    qlora = serving.get("qlora") or {}
    qlora_space = serving.get("qlora_space") or {}
    groq = serving.get("groq") or {}
    model = enrichment.get("model") or {}
    if critic_env_enabled is None:
        critic_env_enabled = (os.environ.get("AI_LOOK_CRITIC_ENABLED") or "").strip().lower() in {
            "1", "true", "yes", "on",
        }

    ml_loaded = bool(enrichment.get("ml_enabled"))
    rag_on = bool(enrichment.get("rag_enabled"))
    lookup_mode = enrichment.get("lookup_mode") or cfg["lookup_mode"]
    qlora_ready = bool(qlora.get("ready") or qlora_space.get("ready"))
    groq_key = groq.get("api_key_present")
    use_llm = bool(cfg["report"]["use_llm"])

    return [
        _component(
            "deterministic_verifier", "Deterministic verifier", "default", True, "ready",
            "Sole authority for finding status/severity/CWE/CVSS/fingerprint. "
            "ML, RAG and LLM output can never confirm or promote a finding.",
            evidence="authoritative_security_decision=false is hardcoded in the orchestrator.",
        ),
        _component(
            "rules_planner", "Rules planner (routing)", "default", True, "ready",
            "Rule-based verification routing; no agent planner in the default design.",
            evidence="Routing eval: rules 36/40 (90%, recall 28/28) vs single ML 30/40, multi ML+RAG 31/40.",
        ),
        _component(
            "ml_triage", "Classical ML triage", "default" if ml_loaded else "unavailable",
            ml_loaded, "ready" if ml_loaded else "unavailable",
            f"Advisory class/CWE suggestions + bounded priority adjustment. "
            f"Model {model.get('version') or 'unknown'}"
            + (f", {model.get('class_labels', 0)} classes / {model.get('cwe_labels', 0)} CWE labels." if ml_loaded else " not loaded."),
            [] if ml_loaded else ["Restore models/ml_triage.json (shipped Word TF-IDF+SGD artifact) and restart the backend."],
            evidence="Finding-like acc 0.807 / macro-F1 0.713 on merged corpus; source-held-out much weaker, so advisory only.",
        ),
        _component(
            "rag", "Hybrid RAG retrieval", "default" if rag_on else "unavailable",
            rag_on, "ready" if rag_on else "unavailable",
            f"Citation-grounded retrieval ({enrichment.get('rag_source') or 'no index'}); "
            "retrieved text is untrusted and CWE-filtered before it can support a finding.",
            [] if rag_on else ["Publish a knowledge index (Knowledge update) or restore data/rag-index.json."],
            evidence="QLoRA+RAG real heldout n=124: authoritative 0.976; citation precision 0.367 -> ~1.0 after deterministic CWE filter (recall 0.669).",
        ),
        _component(
            "authoritative_lookup", "Authoritative lookup (CVE/CWE/KEV/EPSS/OSV)",
            "default", lookup_mode != "off",
            "ready" if lookup_mode != "off" else "disabled",
            f"Lookup mode is '{lookup_mode}' under the active preset "
            f"({'live network, fresh facts' if lookup_mode == 'network' else 'cache-only, no network egress'}). "
            "Only identifiers already on the finding are looked up.",
            ["Apply the Highest accuracy preset for network mode, or Fastest/Balanced for cache-only."],
        ),
        _component(
            "knowledge_updater", "Knowledge updater", "optional", True,
            "ready" if not knowledge.get("error") else "unavailable",
            f"{knowledge.get('stored_documents', 0)} stored documents; index "
            f"{'published' if (knowledge.get('index') or {}).get('exists') else 'seed only'}; "
            f"last run {_last_run_label(knowledge.get('last_run'))}. Atomic publish/rollback.",
            ["Run a knowledge update from the Unified AI Stack card (network sources are explicit)."],
        ),
        _component(
            "qlora", "QLoRA explainer (Qwen2.5-1.5B adapter)",
            "optional" if qlora_ready else "unavailable",
            qlora_ready,
            "ready" if qlora_ready else f"not_ready:{qlora.get('reason') or 'unknown'}",
            "Explainer inside the project chain: Scanner -> Verifier -> ML -> Lookup/RAG -> "
            "QLoRA Space endpoint -> validator/CWE filter -> report. Weights are a separate "
            "artifact; inference is wired in. "
            f"Space: {(qlora_space.get('config') or {}).get('url') or 'https://abdallah-8-ai-look-qlora-explainer.hf.space'} "
            f"(readiness: {qlora_space.get('reason') or 'unknown'}; ZeroGPU visitor quota, demo not production). "
            f"batch_size={cfg['batch_size']} serving hint for a self-hosted endpoint.",
            [] if qlora_ready else [
                "Check the Space is Running on ZERO, or set AI_LOOK_QLORA_SPACE_URL to your Space.",
                "Or serve the adapter yourself (vLLM --enable-lora) and set AI_LOOK_QLORA_BASE_URL.",
                "Disable with AI_LOOK_QLORA_SPACE_ENABLED=0; Groq/deterministic then serve.",
            ],
            evidence="Real heldout n=124: QLoRA+RAG authoritative/JSON 0.976, remediation 0.633, injection 0.774 vs Base+RAG authoritative 0.097. Single p50 20.07s; batch=8 p50 3.90s/item, identical quality.",
        ),
        _component(
            "groq", "Groq explainer (interactive fallback)",
            "optional" if groq_key else "unavailable",
            bool(groq_key) and use_llm,
            "ready" if groq_key else "not_ready:api_key_missing",
            f"Model {groq.get('model') or 'unknown'}; "
            + ("API key present in backend environment (value never shown). " if groq_key
               else "no API key in backend environment. ")
            + ("Attempted by the active preset's chain." if use_llm
               else "Not attempted under the Fastest preset (deterministic report)."),
            [] if groq_key else ["Set the Groq API key env var in the backend environment (never in the browser) and restart."],
            evidence="Live latency previously 5.5-6.5s; quality on the real heldout is unmeasured (no key in the eval kernel). Preview model, tight free limits: development/demo, not guaranteed production.",
        ),
        _component(
            "deterministic_report", "Deterministic report template", "default", True, "ready",
            "Always-available final fallback; also the whole report under the Fastest preset. "
            "Citations pass the same CWE filter.",
        ),
        _component(
            "single_llm", "Single-LLM explainer (default design)", "default", use_llm,
            "ready" if use_llm else "disabled_by_preset",
            "One validated LLM call per report through the QLoRA -> QLoRA Space -> Groq -> deterministic chain. "
            + ("Active under the current preset." if use_llm
               else "Off under Fastest; apply Balanced or Highest accuracy to enable."),
            [] if use_llm else ["Apply the Balanced or Highest accuracy preset."],
            evidence="Live single vs multi both 6/6, but multi used ~2.4x tokens / ~3.3x time; single stays default.",
        ),
        _component(
            "multi_agent", "Multi-agent orchestration", "experimental", False, "disabled",
            "Experimental only. Presets never enable it and there is no UI toggle: "
            "it did not beat rules/single on numbers and costs more.",
            [
                "Re-run the matched rules/single/multi calibration at the same budget after quota allows.",
                "Only wire it as default if it wins on accuracy AND safety; until then run it from experiments/ explicitly.",
            ],
            evidence="Routing: multi ML+RAG 31/40 vs rules 36/40. Live: multi 6/6 = single 6/6 at ~2.4x tokens / ~3.3x time. Multi+critic live was 1/6 and unsafe.",
        ),
        _component(
            "critic", "Independent critic", "experimental", bool(critic_env_enabled),
            "enabled_by_env" if critic_env_enabled else "disabled",
            "Structurally repaired (separate sufficiency/trust/scope axes + policy gate) but "
            "disabled by default; presets never enable it. Live calibration stopped at HTTP 429, "
            "so there is no measured win over rules/single.",
            [
                "Set AI_LOOK_CRITIC_ENABLED=1 in the backend environment for an experiment (restart required).",
                "Re-run the documented live calibration (docs/critic-repair.md) when quota allows.",
                "Keep disabled as default until it beats rules+single with full safety.",
            ],
            evidence="Pre-repair live multi+critic 1/6; scripted-critic routing 35/40 came from hand-written weak-evidence rules, not reasoning. Calibration n=20: rules 1.00, single 0.85, then 429 hard stop.",
        ),
        _component(
            "fp_model_shipped", "False-positive model (shipped)", "default", ml_loaded,
            "ready" if ml_loaded else "unavailable",
            "FP-risk inside the shipped ML artifact; bounded priority adjustment only, "
            "confirmed findings are never demoted. Confidence remains the strongest prioritization signal.",
            evidence="Evidence-twin eval: shipped FP model AUC 0.663; confidence-only P@20 1.00 / AUC 0.704.",
        ),
        _component(
            "fp_model_new", "False-positive model (new, evidence twins)", "disabled", False,
            "not_shipped",
            "Trained on 269 vulnerable/safe evidence twins but NOT shipped: it improved "
            "calibration and lost prioritization, so it stays out of the product path.",
            [
                "Collect real labelled feedback (Docker labs / human review), not only synthetic twins.",
                "Ship only if it beats confidence-only prioritization and the shipped model on held-out data.",
            ],
            evidence="New FP model AUC 0.657 / Brier 0.180 but P@20 0.25 vs confidence-only 1.00; shipped AUC 0.663. Verdict: do not ship.",
        ),
        _component(
            "licensing", "Licensing / ownership",
            "default" if license_present else "disabled",
            license_present,
            "ready" if license_present else "pending_team_decision",
            ("A LICENSE file exists in the repo root." if license_present else
             "No LICENSE file and no team decision yet: default copyright applies "
             "(no copying/sale outside the team). Audit + drafts exist; choosing is a team decision."),
            [] if license_present else [
                "Team decides ownership + license (see docs/licensing-decision-ar.md and docs/licensing-drafts/).",
                "Add the chosen LICENSE + NOTICE and an SBOM before any public/commercial release.",
            ],
            evidence="docs/licensing-audit.md inventories obligations (Qwen Apache-2.0, CC-BY-4.0 data, NVD/CWE/KEV/EPSS/OSV attribution, OFL fonts).",
        ),
    ]
