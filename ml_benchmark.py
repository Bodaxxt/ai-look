"""Fixture benchmark for advisory ML triage integration."""
from __future__ import annotations

import time
from pathlib import Path

from code_lab import run_code_benchmark
from core_engine import Finding, FindingStatus, Severity
from ml_triage import MLTriage, annotate_findings

CASES = [
    ("SQL injection in login query allows authentication bypass", "sqli"),
    ("Reflected cross-site scripting XSS in search parameter", "xss"),
    ("Server-side request forgery SSRF to internal metadata service", "ssrf"),
    ("OS command injection through filename parameter", "cmdi"),
    ("Path traversal allows reading arbitrary files", "pathtraver"),
    ("Broken access control allows another user account access", "access_control"),
]


def run_ml_benchmark(model_path: str | Path = "models/ml_triage.json") -> dict:
    started = time.perf_counter()
    triage = MLTriage.from_path(model_path)
    predictions = []
    correct = 0
    top3 = 0
    for text, expected in CASES:
        result = triage.predict_text(text)
        labels = [item["label"] for item in result["ml_class_suggestions"]]
        correct += labels[0] == expected
        top3 += expected in labels[:3]
        predictions.append({"text": text, "expected": expected, **result})
    findings = [
        Finding(
            type="SQL_INJECTION", target="/login", parameter="id", method="GET",
            severity=Severity.HIGH, confidence=0.95, cwe_id="CWE-89", cvss_score=8.0,
            source="DAST", status=FindingStatus.CONFIRMED,
            evidence=["Boolean TRUE/FALSE controls differed repeatedly"],
            priority_score=80,
        ),
        Finding(
            type="XSS", target="/search", parameter="q", method="GET",
            severity=Severity.MEDIUM, confidence=0.45, cwe_id="CWE-79",
            source="DAST", status=FindingStatus.OPEN,
            evidence=["Marker reflected once; browser proof pending"],
            priority_score=40,
        ),
    ]
    before = [(f.status, f.cwe_id, f.cvss_score, f.severity) for f in findings]
    annotate_findings(findings, triage)
    after = [(f.status, f.cwe_id, f.cvss_score, f.severity) for f in findings]
    return {
        "model_version": triage.model_version,
        "artifact_sha256": triage.artifact_sha256,
        "fixture_cases": len(CASES),
        "fixture_accuracy": correct / len(CASES),
        "fixture_top3_accuracy": top3 / len(CASES),
        "predictions": predictions,
        "authoritative_fields_unchanged": before == after,
        "confirmed_never_demoted": findings[0].ml_priority_adjustment >= 0,
        "findings": [f.model_dump(mode="json") for f in findings],
        "code_benchmark": run_code_benchmark(),
        "duration_seconds": round(time.perf_counter() - started, 3),
        "network_used": False,
    }
