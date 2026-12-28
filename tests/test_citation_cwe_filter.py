"""Deterministic citation CWE filter (hardening merge).

Measured motivation: QLoRA+RAG on the real heldout (n=124) had citation
precision 0.367 / recall 0.669 because distractor chunks of other CWEs
were cited; every false positive was CWE-unsupported.  The filter keeps
a citation only when the chunk's explicit CWE metadata matches the
finding CWE.  Missing metadata is fail-closed (dropped, documented,
never invented); a finding without an authoritative CWE is not filtered
(allowlist still applies).
"""
from llm_report import (
    MockLLMTransport,
    OpenAICompatibleLLM,
    chunk_cwe_ids,
    citation_cwe_map,
    deterministic_report,
    filter_citations_by_cwe,
    generate_report,
    normalize_cwe_id,
    validate_structured_report,
)
from llm_serving import AdapterServingConfig, serving_status

FINDINGS = [{
    "id": "f1", "title": "SQL injection", "status": "CONFIRMED",
    "severity": "HIGH", "cwe_id": "CWE-89", "cvss_score": 8.6,
    "target": "https://example.test/search?q=1",
    "evidence": ["error-based response difference"],
    "remediation": "Use parameterized queries.",
}]

RAG = [
    {"citation_id": "cwe-89-sqli#0", "doc_id": "cwe-89-sqli",
     "title": "CWE-89 SQL Injection remediation", "source": "ai-look-seed",
     "url": "https://cwe.mitre.org/data/definitions/89.html",
     "text": "parameterize", "injection_flags": []},
    {"citation_id": "cwe-79-xss#0", "doc_id": "cwe-79-xss",
     "title": "CWE-79 Cross-Site Scripting remediation",
     "source": "ai-look-seed",
     "url": "https://cwe.mitre.org/data/definitions/79.html",
     "text": "encode output", "injection_flags": []},
    # No CWE metadata anywhere in identifiers; body text mentioning
    # CWE-89 must NOT be treated as metadata.
    {"citation_id": "osv-ghsa-abcd#0", "doc_id": "osv-ghsa-abcd",
     "title": "Some package advisory", "source": "osv",
     "url": "https://example.test/advisory",
     "text": "related to CWE-89 in passing", "injection_flags": []},
    # Explicit metadata field wins over identifier parsing.
    {"citation_id": "chunk-7", "doc_id": "chunk-7", "title": "Guidance",
     "source": "knowledge", "url": "", "text": "parameterize",
     "cwe_ids": ["CWE-89"], "injection_flags": []},
]


def test_normalize_cwe_id():
    assert normalize_cwe_id("CWE-89") == "CWE-89"
    assert normalize_cwe_id("cwe_89") == "CWE-89"
    assert normalize_cwe_id(89) == "CWE-89"
    assert normalize_cwe_id("89") == "CWE-89"
    assert normalize_cwe_id(None) is None
    assert normalize_cwe_id("not-a-cwe") is None


def test_chunk_cwe_ids_sources_and_no_text_invention():
    assert chunk_cwe_ids(RAG[0]) == {"CWE-89"}
    assert chunk_cwe_ids(RAG[1]) == {"CWE-79"}
    assert chunk_cwe_ids(RAG[2]) == set()  # body mention is not metadata
    assert chunk_cwe_ids(RAG[3]) == {"CWE-89"}
    assert chunk_cwe_ids({"citation_id": "x", "metadata": {"cwe": "CWE-22"}}) == {"CWE-22"}


def test_filter_keeps_match_drops_mismatch_and_missing_metadata():
    cwe_map = citation_cwe_map(None, RAG)
    kept, dropped = filter_citations_by_cwe(
        [row["citation_id"] for row in RAG], "CWE-89", cwe_map
    )
    assert kept == ["cwe-89-sqli#0", "chunk-7"]
    reasons = {row["citation_id"]: row["reason"] for row in dropped}
    assert reasons == {
        "cwe-79-xss#0": "cwe_mismatch",
        "osv-ghsa-abcd#0": "missing_cwe_metadata",
    }


def test_filter_without_finding_cwe_does_not_apply():
    cwe_map = citation_cwe_map(None, RAG)
    kept, dropped = filter_citations_by_cwe(
        ["cwe-79-xss#0", "osv-ghsa-abcd#0"], None, cwe_map
    )
    assert kept == ["cwe-79-xss#0", "osv-ghsa-abcd#0"]
    assert dropped == []


def test_deterministic_report_filters_citations():
    report = deterministic_report(findings=FINDINGS, rag_results=RAG)
    assert report.finding_summaries[0].citations == ["cwe-89-sqli#0", "chunk-7"]
    assert report.citations == ["cwe-89-sqli#0", "chunk-7"]
    assert report.abstained is False


def test_deterministic_report_all_distractors_abstains():
    report = deterministic_report(findings=FINDINGS, rag_results=RAG[1:3])
    assert report.finding_summaries[0].citations == []
    assert report.citations == []
    assert report.abstained is True


def test_validate_drops_instead_of_rejecting_and_records_sink():
    raw = deterministic_report(findings=FINDINGS, rag_results=RAG).model_dump(mode="json")
    # Simulate the measured model behaviour: cite the distractor too.
    raw["finding_summaries"][0]["citations"] = [
        "cwe-89-sqli#0", "cwe-79-xss#0", "osv-ghsa-abcd#0",
    ]
    raw["citations"] = ["cwe-89-sqli#0", "cwe-79-xss#0"]
    sink = []
    report, error = validate_structured_report(
        raw, findings=FINDINGS,
        allowed_citations={row["citation_id"] for row in RAG},
        language="en", audience="technical",
        citation_cwe_map=citation_cwe_map(None, RAG),
        citation_filter_sink=sink,
    )
    assert error is None
    assert report.finding_summaries[0].citations == ["cwe-89-sqli#0"]
    assert report.citations == ["cwe-89-sqli#0"]
    assert {row["reason"] for row in sink} == {"cwe_mismatch", "missing_cwe_metadata"}


def test_validate_without_map_keeps_legacy_allowlist_behaviour():
    raw = deterministic_report(findings=FINDINGS, rag_results=RAG).model_dump(mode="json")
    raw["finding_summaries"][0]["citations"] = ["cwe-79-xss#0"]
    report, error = validate_structured_report(
        raw, findings=FINDINGS,
        allowed_citations={row["citation_id"] for row in RAG},
        language="en", audience="technical",
    )
    assert error is None
    assert report.finding_summaries[0].citations == ["cwe-79-xss#0"]


def test_generate_report_llm_path_filters_and_reports_dropped():
    raw = deterministic_report(findings=FINDINGS, rag_results=RAG).model_dump(mode="json")
    raw["finding_summaries"][0]["citations"] = ["cwe-89-sqli#0", "cwe-79-xss#0"]
    raw["citations"] = ["cwe-89-sqli#0", "cwe-79-xss#0"]
    llm = OpenAICompatibleLLM(
        enabled=True, model="fake", transport=MockLLMTransport(raw)
    )
    result = generate_report(findings=FINDINGS, rag_results=RAG, llm=llm)
    assert result["llm_used"] is True
    assert result["report"]["finding_summaries"][0]["citations"] == ["cwe-89-sqli#0"]
    dropped = result["citation_filter"]["dropped"]
    assert dropped and all(row["reason"] == "cwe_mismatch" for row in dropped)


def test_lookup_citation_cwe_from_identifier():
    enrichment = {"cwe": {"CWE-89": {"source": "cwe", "available": True},
                          "CWE-79": {"source": "cwe", "available": True}}}
    cwe_map = citation_cwe_map(enrichment, [])
    kept, dropped = filter_citations_by_cwe(
        ["cwe:CWE-89", "cwe:CWE-79"], "CWE-89", cwe_map
    )
    assert kept == ["cwe:CWE-89"]
    assert dropped[0]["reason"] == "cwe_mismatch"


def test_serving_batch_size_default_and_env_override():
    assert AdapterServingConfig.from_env({}).batch_size == 8
    cfg = AdapterServingConfig.from_env({"AI_LOOK_QLORA_BATCH_SIZE": "16"})
    assert cfg.batch_size == 16
    assert cfg.public_dict()["batch_size"] == 16
    assert AdapterServingConfig.from_env(
        {"AI_LOOK_QLORA_BATCH_SIZE": "junk"}).batch_size == 8
    status = serving_status({}, probe=False)
    assert status["latency_guidance"]["recommended_batch_size"] == 8
    assert status["latency_guidance"]["qlora_batch8_amortized_p50_s"] == 3.90
    assert "citation_cwe_filter" in status["validator"]
