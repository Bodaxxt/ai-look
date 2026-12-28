"""QLoRA Space is wired into the project chain, not a separate demo."""
import json

from llm_report import MockLLMTransport, deterministic_report
from llm_serving import (SPACE_PROFILE, SpaceServingConfig, build_explainer_chain,
                         serving_status, space_readiness)

FINDINGS = [{"id": "f1", "title": "SQL injection", "status": "CONFIRMED",
             "severity": "HIGH", "cwe_id": "CWE-89", "cvss_score": 8.6,
             "target": "https://lab.test/item?id=1",
             "evidence": ["boolean controls differed repeatably"],
             "remediation": "Use parameterized queries.", "ml_class": "sqli"}]
RAG = [{"citation_id": "cwe-89-sqli#0", "cwe_ids": ["CWE-89"], "title": "CWE-89",
        "source": "cwe", "url": "", "text": "parameterize queries",
        "injection_flags": []}]


def _space_transport(calls):
    def transport(data):
        calls.append(data)
        return {"status": data[0], "severity": data[1], "cwe": data[2],
                "explanation": "QLoRA Space explained the confirmed SQLi.",
                "remediation": "Use parameterized queries with bind variables.",
                "citations": ["cwe-89-sqli#0"], "abstain": False}
    return transport


def test_space_is_default_chain_link_and_used_with_validator():
    calls = []
    chain = build_explainer_chain(
        environ={}, probe_adapter=False,
        transports={SPACE_PROFILE: _space_transport(calls)})
    names = [p["name"] for p in chain.status()["providers"]]
    assert names == ["qlora-qwen25-1.5b", "qlora-space", "groq-qwen"]
    result = chain.generate(findings=FINDINGS, rag_results=RAG)
    assert result["llm_used"] is True
    assert result["generator"] == "llm:qlora-space:qwen2.5-1.5b-adapter-v4"
    assert result["provenance"]["provider"] == "qlora-space"
    summary = result["report"]["finding_summaries"][0]
    assert summary["status"] == "CONFIRMED" and summary["severity"] == "HIGH"
    assert summary["cwe_id"] == "CWE-89"
    assert summary["citations"] == ["cwe-89-sqli#0"]
    assert "QLoRA Space explained" in summary["explanation"]
    assert calls and calls[0][:4] == ["CONFIRMED", "HIGH", "CWE-89", "sqli"]


def test_space_failure_falls_back_to_groq_then_deterministic():
    def boom(data):
        raise RuntimeError("quota exhausted")
    report = deterministic_report(findings=FINDINGS, rag_results=RAG).model_dump(mode="json")
    chain = build_explainer_chain(
        environ={"GROQ_API_KEY": "test-only"}, probe_adapter=False,
        transports={SPACE_PROFILE: boom, "groq-qwen": MockLLMTransport(report)})
    result = chain.generate(findings=FINDINGS, rag_results=RAG)
    assert result["llm_used"] is True
    assert result["provenance"]["provider"] == "groq-qwen"
    assert "qlora-space" in (result["provenance"]["fallback_reason"] or "")


def test_space_can_be_disabled_by_env():
    cfg = SpaceServingConfig.from_env({"AI_LOOK_QLORA_SPACE_ENABLED": "0"})
    assert cfg.enabled is False
    assert space_readiness(cfg)["reason"] == "disabled_by_env"
    status = serving_status({"AI_LOOK_QLORA_SPACE_ENABLED": "0"}, probe=False)
    assert status["chain"][1] == "qlora-space"
    assert status["qlora_space"]["config"]["url"].endswith("hf.space")
