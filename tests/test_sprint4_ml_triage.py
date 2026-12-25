import json

import pytest

from config import load_settings
from core_engine import Finding, FindingStatus, FindingsPipeline, Severity
from ml_triage import MLModelError, MLTriage, annotate_findings, char_wb_ngrams, word_ngrams


def tiny_artifact():
    return {
        "schema_version": 1,
        "model_version": "test-v1",
        "class_model": {
            "labels": ["sqli", "xss"],
            "intercept": [0.0, 0.0],
            "temperature": 1.0,
            "features": {
                "sql": {"kind": "word", "idf": 1.0, "weights": {"0": 3.0}},
                "injection": {"kind": "word", "idf": 1.0, "weights": {"0": 2.0}},
                "xss": {"kind": "word", "idf": 1.0, "weights": {"1": 3.0}},
                "scripting": {"kind": "word", "idf": 1.0, "weights": {"1": 2.0}},
            },
        },
        "cwe_model": {
            "labels": ["CWE-89", "CWE-79"],
            "intercept": [0.0, 0.0],
            "temperature": 1.0,
            "features": {
                "sql": {"kind": "word", "idf": 1.0, "weights": {"0": 3.0}},
                "xss": {"kind": "word", "idf": 1.0, "weights": {"1": 3.0}},
            },
        },
        "false_positive_model": {
            "intercept": 0.0,
            "weights": {"confidence": -2.0, "is_confirmed": -2.0, "ml_confidence": -1.0},
            "experimental": True,
        },
    }


def finding(status=FindingStatus.CONFIRMED):
    return Finding(
        type="SQL_INJECTION", target="/login", parameter="id", method="GET",
        severity=Severity.HIGH, confidence=0.95, cwe_id="CWE-89", cvss_score=8.0,
        source="DAST", status=status, evidence=["SQL injection boolean controls differed"],
        fingerprint="abc", priority_score=80,
    )


def test_feature_extraction():
    assert word_ngrams("SQL injection SQL")["sql injection"] == 1
    assert char_wb_ngrams("sql")[" sq"] == 1


def test_prediction_contract_and_authority_invariant():
    triage = MLTriage(tiny_artifact())
    item = finding()
    annotate_findings([item], triage)
    assert item.ml_class == "sqli"
    assert item.ml_cwe_suggestions[0]["cwe"] == "CWE-89"
    assert item.status == FindingStatus.CONFIRMED
    assert item.cwe_id == "CWE-89"
    assert item.cvss_score == 8.0
    assert item.ml_priority_adjustment >= 0
    assert 0 <= item.ml_false_positive_risk <= 1


def test_open_candidate_adjustment_bounded():
    triage = MLTriage(tiny_artifact())
    item = finding(FindingStatus.OPEN)
    item.confidence = 0.1
    annotate_findings([item], triage)
    assert -5 <= item.ml_priority_adjustment <= 5
    assert item.status == FindingStatus.OPEN


def test_missing_and_corrupt_model_fallback(tmp_path):
    assert MLTriage.try_from_path(tmp_path / "missing.json") is None
    corrupt = tmp_path / "corrupt.json"
    corrupt.write_text("{nope", encoding="utf-8")
    assert MLTriage.try_from_path(corrupt) is None
    with pytest.raises(MLModelError):
        MLTriage.from_path(corrupt)


def test_config_ml_defaults_disabled(tmp_path):
    config = tmp_path / "config.yaml"
    config.write_text("database:\n  path: ':memory:'\n", encoding="utf-8")
    settings = load_settings(config)
    assert settings.ml.enabled is False
    assert settings.ml.model_path == "models/ml_triage.json"


@pytest.mark.asyncio
async def test_ml_fields_persist_round_trip(tmp_path):
    artifact = tmp_path / "model.json"
    artifact.write_text(json.dumps(tiny_artifact()), encoding="utf-8")
    pipeline = FindingsPipeline(
        db_name=str(tmp_path / "db.sqlite"), enable_ai=False,
        ml_triage=MLTriage.from_path(artifact),
    )
    await pipeline.db_manager.connect()
    try:
        item = finding()
        await pipeline.process(
            "p", "s1", "2026-12-25T00:00:00Z", {"abc"}, [item]
        )
        loaded = await pipeline.db_manager.get_active_findings("p")
    finally:
        await pipeline.close()
    assert loaded[0].ml_class == "sqli"
    assert loaded[0].ml_model_version == "test-v1"
    assert loaded[0].ml_cwe_suggestions[0]["cwe"] == "CWE-89"
