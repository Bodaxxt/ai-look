"""Focused tests for evidence_dataset (hardening item 4). No DAST (slow)."""
import json

import evidence_dataset as ed


def test_sanitize_evidence_redacts_secrets_and_ports():
    text = "api_key = 'sk-live-1234567890' at http://127.0.0.1:54321/x Bearer abcdefgh1234"
    out = ed.sanitize_evidence(text)
    assert "sk-live" not in out
    assert "54321" not in out
    assert "abcdefgh1234" not in out
    assert "<redacted>" in out


def test_sast_twins_produce_tp_fp_and_clean_rows():
    rows = ed.build_rows(variants=2, include_dast=False)
    summary = ed.summarize(rows)
    assert summary["rows"] > 50
    # vulnerable twins flagged, safe near-miss flagged (FP), safe clean silent
    assert summary["by_truth_outcome"].get("vulnerable:confirmed", 0) > 0
    assert summary["by_truth_outcome"].get("safe:confirmed", 0) > 0
    assert summary["by_truth_outcome"].get("safe:no_finding", 0) > 0
    assert summary["fp_candidates"] > 0
    assert summary["tp_candidates"] > summary["fp_candidates"]


def test_no_raw_secret_values_in_rows():
    rows = ed.build_rows(variants=1, include_dast=False)
    blob = json.dumps(rows)
    assert "sk-fixture" not in blob
    assert "fixture-only-value" not in blob


def test_group_split_never_splits_template():
    rows = ed.build_rows(variants=2, include_dast=False)
    cands = ed.candidate_rows(rows)
    groups = {r["group"] for r in cands}
    # each template maps to exactly one group (split key), variants share it
    by_template = {}
    for r in cands:
        by_template.setdefault(r["template_id"], set()).add(r["group"])
    assert all(len(v) == 1 for v in by_template.values())
    assert len(groups) >= 10


def test_evaluate_reports_baselines_and_heldout():
    rows = ed.build_rows(variants=4, include_dast=False)
    result = ed.evaluate(rows)
    kfold = result["group_kfold"]
    for key in ("new_logistic", "baseline_shipped_fp_model",
                "baseline_confidence_only", "baseline_status_only"):
        assert kfold[key]["n"] == result["candidates"]
        assert 0.0 <= kfold[key]["brier"] <= 1.0
    assert "sast_variants" in result["source_heldout"]
    assert result["latency"]["predict_ms_per_row"] >= 0


def test_logistic_learns_separable_signal():
    X = [[0.0], [0.1], [0.2], [0.8], [0.9], [1.0]] * 4
    y = [0, 0, 0, 1, 1, 1] * 4
    model = ed.LogisticFP().fit(X, y)
    assert model.predict_one([0.05]) < 0.5 < model.predict_one([0.95])


def test_write_private_dataset_manifest_hash(tmp_path):
    rows = ed.build_rows(variants=1, include_dast=False)
    manifest = ed.write_private_dataset(rows, tmp_path, {"ok": True})
    import hashlib
    payload = (tmp_path / "evidence-dataset.jsonl").read_bytes()
    assert hashlib.sha256(payload).hexdigest() == manifest["dataset_sha256"]
    assert (tmp_path / "manifest.json").exists()
