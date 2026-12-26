"""Unified honest benchmark: deterministic vs +ML vs +ML/RAG vs +LLM(mock),
and rules vs single-agent vs multi-agent under the same proposal budget.

Lab fixtures only. This measures enrichment plumbing and advisory quality
on a small labelled fixture set -- it is not a scanner detection benchmark
and must not be quoted as one. LLM mode uses a deterministic mock transport
unless a caller injects a real one; no live calls happen by default.
"""
from __future__ import annotations

import asyncio
import time
from typing import Any, Dict, List, Optional, Sequence

# (type, cwe, expected_ml_class, expected_citation_doc, evidence)
FIXTURES = [
    ("SQL_INJECTION", "CWE-89", "sqli", "cwe-89-sqli",
     "boolean based SQL injection confirmed on search parameter"),
    ("REFLECTED_XSS", "CWE-79", "xss", "cwe-79-xss",
     "reflected cross site scripting executes in browser"),
    ("SSRF", "CWE-918", "ssrf", "cwe-918-ssrf",
     "server side request forgery fetches internal metadata address"),
    ("PATH_TRAVERSAL", "CWE-22", "pathtraver", "cwe-22-path-traversal",
     "path traversal download escapes intended directory"),
    ("COMMAND_INJECTION", "CWE-78", "cmdi", "cwe-78-command-injection",
     "command injection shell metacharacters reach process execution"),
    ("MISSING_AUTHORIZATION", "CWE-862", "access_control", "cwe-862-access-control",
     "missing authorization tenant reads another tenant object IDOR"),
    ("HARDCODED_SECRET", "CWE-798", "secrets", "cwe-798-secrets",
     "hardcoded credential secret committed in repository"),
    ("VULNERABLE_DEPENDENCY", None, "supply_chain", "sca-dependency-risk",
     "vulnerable dependency package advisory fixed version available"),
]


def _fixture_findings() -> List[Dict[str, Any]]:
    return [
        {
            "id": f"fixture-{i+1}", "type": ftype, "target": "http://127.0.0.1/lab",
            "parameter": "q", "method": "GET", "severity": "HIGH",
            "confidence": 0.95, "status": "CONFIRMED", "cwe_id": cwe,
            "source": "LAB_FIXTURE", "evidence": [evidence],
            "priority_score": 70.0, "priority_reasons": ["fixture"],
            "fingerprint": f"fixture-fp-{i+1}",
        }
        for i, (ftype, cwe, _cls, _doc, evidence) in enumerate(FIXTURES)
    ]


def run_unified_benchmark(enricher: Any = None) -> Dict[str, Any]:
    from enrichment import EnrichmentOptions, FindingEnricher, default_enricher

    enricher = enricher or default_enricher()
    findings = _fixture_findings()
    modes: Dict[str, Any] = {}

    # deterministic only: no ML, no RAG, no lookup
    started = time.perf_counter()
    plain = FindingEnricher(EnrichmentOptions(
        enabled=True, use_ml=False, use_rag=False, lookup_mode="off"))
    out = plain.enrich_dicts(findings)
    modes["deterministic_only"] = {
        "ml_class_accuracy": None, "rag_citation_recall": None,
        "authoritative_unchanged": all(
            o["status"] == f["status"] and o.get("cwe_id") == f.get("cwe_id")
            for o, f in zip(out, findings)),
        "latency_ms": round((time.perf_counter() - started) * 1000, 2),
    }

    for name, use_rag in (("plus_ml", False), ("plus_ml_rag", True)):
        started = time.perf_counter()
        opts = EnrichmentOptions(enabled=True, use_ml=True, use_rag=use_rag,
                                 lookup_mode="cache")
        worker = FindingEnricher(opts, ml_triage=enricher.ml,
                                 rag_index=enricher.rag if use_rag else None,
                                 knowledge=enricher.knowledge)
        enriched = worker.enrich_dicts(findings)
        correct = sum(
            1 for item, fixture in zip(enriched, FIXTURES)
            if item.get("ml_class") == fixture[2]
        )
        citation_hits = 0
        for item, fixture in zip(enriched, FIXTURES):
            citations = ((item.get("enrichment") or {}).get("rag") or {}).get("citations") or []
            if any(str(c.get("doc_id")) == fixture[3] for c in citations):
                citation_hits += 1
        modes[name] = {
            "ml_class_accuracy": round(correct / len(FIXTURES), 4),
            "ml_top3_accuracy": round(sum(
                1 for item, fixture in zip(enriched, FIXTURES)
                if fixture[2] in [s.get("label") for s in item.get("ml_class_suggestions") or []][:3]
            ) / len(FIXTURES), 4),
            "rag_citation_recall": round(citation_hits / len(FIXTURES), 4) if use_rag else None,
            "authoritative_unchanged": all(
                o["status"] == f["status"] and o.get("cwe_id") == f.get("cwe_id")
                for o, f in zip(enriched, findings)),
            "latency_ms": round((time.perf_counter() - started) * 1000, 2),
        }

    # +LLM with deterministic mock transport (no live call, no cost)
    from llm_report import MockLLMTransport, OpenAICompatibleLLM, deterministic_report
    from ml_rag_pipeline import run_ml_rag_pipeline

    enriched = enricher.enrich_dicts(findings)
    rag_results = [
        c for item in enriched
        for c in ((item.get("enrichment") or {}).get("rag") or {}).get("citations") or []
    ]
    base = deterministic_report(
        findings=enriched, coverage=[], enrichment={}, rag_results=rag_results,
        language="en", audience="technical",
    )
    mock = OpenAICompatibleLLM(
        enabled=True, provider="mock", model="mock",
        transport=MockLLMTransport(base.model_dump(mode="json")),
    )
    started = time.perf_counter()
    result = run_ml_rag_pipeline(
        findings, rag_index=enricher.rag, knowledge=enricher.knowledge,
        llm=mock, ml_triage=enricher.ml, use_ml=True, use_rag=True,
        enrich=True, language="en", audience="technical",
    )
    modes["plus_llm_mock"] = {
        "llm_used": bool(result["report"].get("llm_used")),
        "generator": result["report"].get("generator"),
        "live_llm_used": False,
        "authoritative_unchanged": result["pipeline"]["authoritative_fields_unchanged"],
        "latency_ms": round((time.perf_counter() - started) * 1000, 2),
    }

    # CLI runs inside asyncio.run(_run(...)); API runs in a worker thread.
    # Support both without nesting event loops.
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        agents = asyncio.run(_agent_comparison(enriched))
    else:
        import threading

        box = {}

        def _run_agents():
            box["agents"] = asyncio.run(_agent_comparison(enriched))

        thread = threading.Thread(target=_run_agents, daemon=True)
        thread.start()
        thread.join(timeout=60)
        agents = box.get("agents") or {}
    return {
        "benchmark": "unified-enrichment-lab-fixtures",
        "fixtures": len(FIXTURES),
        "modes": modes,
        "agents": agents,
        "limits": [
            "Small labelled fixture set; measures advisory plumbing, not scanner detection.",
            "LLM mode is a deterministic mock; no live provider was called.",
            "Agent comparison uses scripted proposers under one shared proposal budget; "
            "it does not prove multi-agent superiority with real models.",
        ],
    }


async def _agent_comparison(enriched: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
    """Rules vs single vs multi-agent proposal quality, same budget.

    Each strategy may propose at most `budget` capabilities for the fixture
    findings; a proposal is correct when it matches the deterministic
    capability for the fixture type. Multi-agent = proposer + critic filter
    (scripted), showing the gate mechanics honestly.
    """
    capability_for = {
        "SQL_INJECTION": "sqli.assess", "REFLECTED_XSS": "xss.assess",
        "SSRF": "lab.ssrf", "PATH_TRAVERSAL": "lab.path_traversal",
        "COMMAND_INJECTION": "cmdi.assess",
        "MISSING_AUTHORIZATION": "authz.matrix",
        "HARDCODED_SECRET": "code.sast", "VULNERABLE_DEPENDENCY": "code.sca",
    }
    ml_to_capability = {
        "sqli": "sqli.assess", "xss": "xss.assess", "ssrf": "lab.ssrf",
        "pathtraver": "lab.path_traversal", "cmdi": "cmdi.assess",
        "access_control": "authz.matrix", "secrets": "code.sast",
        "supply_chain": "code.sca",
    }
    budget = len(enriched)

    def score(proposals: List[Optional[str]]) -> Dict[str, Any]:
        correct = sum(
            1 for proposal, item in zip(proposals, enriched)
            if proposal == capability_for.get(str(item.get("type")))
        )
        return {
            "proposals": len([p for p in proposals if p]),
            "budget": budget,
            "correct": correct,
            "accuracy": round(correct / budget, 4) if budget else 0.0,
        }

    rules = [capability_for.get(str(item.get("type"))) for item in enriched]
    single = [ml_to_capability.get(str(item.get("ml_class") or "")) for item in enriched]
    # Critic: drop low-confidence ML proposals instead of guessing.
    multi = [
        proposal if float(item.get("ml_confidence") or 0.0) >= 0.20 else None
        for proposal, item in zip(single, enriched)
    ]
    return {
        "rules": score(rules),
        "single_agent_ml": score(single),
        "multi_agent_proposer_critic": score(multi),
        "note": "Scripted proposers, shared budget; policy gate/scope/budget "
                "checks in ToolRegistry remain authoritative for execution.",
    }
