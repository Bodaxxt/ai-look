import json
from pathlib import Path

import pytest

from adapters.adapter1.deps import (
    DependencyAdapter,
    LocalAdvisoryProvider,
    specifiers_overlap,
    version_satisfies,
)
from adapters.adapter1.sast import SASTAdapter
from code_lab import fixture_dir, run_code_benchmark
from code_scan import run_code_scan
from config import load_settings
from main import cli


def test_sast_vulnerable_and_safe_twins():
    result = SASTAdapter().scan_path(fixture_dir())
    assert result.files_scanned == 2
    assert {f.type for f in result.findings} == {
        "SAST-HARDCODED-SECRET",
        "SAST-SQL-INJECTION",
        "SAST-COMMAND-INJECTION",
        "SAST-CODE-INJECTION",
        "SAST-UNSAFE-DESERIALIZATION",
        "SAST-PATH-TRAVERSAL",
        "SAST-SSRF",
    }
    assert all(f.target == "vulnerable.py" for f in result.findings)
    assert all("fixture-secret-value" not in " ".join(f.evidence) for f in result.findings)
    assert all(f.cwe_id and f.priority_score == 0 for f in result.findings)


def test_sast_dynamic_unknown_is_candidate_and_parameterized_is_safe(tmp_path):
    (tmp_path / "app.py").write_text(
        "def f(cursor, user_id):\n"
        "    cursor.execute('SELECT * FROM t WHERE id=' + str(user_id))\n"
        "    cursor.execute('SELECT * FROM t WHERE id=?', (user_id,))\n",
        encoding="utf-8",
    )
    findings = SASTAdapter().scan_path(tmp_path).findings
    assert len(findings) == 1
    assert findings[0].status.value == "OPEN"
    assert findings[0].requires_human_review is True


def test_sast_limits_symlink_and_ignored_dirs(tmp_path):
    (tmp_path / "ok.py").write_text("x = 1\n", encoding="utf-8")
    (tmp_path / "big.py").write_text("x = '" + "a" * 100 + "'\n", encoding="utf-8")
    vendor = tmp_path / "vendor"
    vendor.mkdir()
    (vendor / "bad.py").write_text("eval(input())\n", encoding="utf-8")
    result = SASTAdapter(max_file_bytes=20).scan_path(tmp_path)
    assert result.files_scanned == 1
    assert result.findings == []
    assert any(item["reason"] == "file-too-large" for item in result.skipped)
    assert any(item["reason"] == "ignored-directory" for item in result.skipped)


def test_sca_manifests_and_offline_provider():
    provider = LocalAdvisoryProvider.from_path(fixture_dir() / "advisories.json")
    result = DependencyAdapter(provider).scan_path(fixture_dir())
    assert result.manifests_scanned == 2
    assert len(result.dependencies) == 3
    assert {f.target for f in result.findings} == {
        "pypi:fixture-vulnerable-package",
        "npm:fixture-npm-package",
    }
    assert all(f.status.value == "CONFIRMED" for f in result.findings)
    assert result.summary()["network_used"] is False


def test_sca_pyproject_package_lock_and_range_candidate(tmp_path):
    (tmp_path / "pyproject.toml").write_text(
        '[project]\nname="x"\nversion="1"\ndependencies=["demo-pkg>=1.0,<2.0"]\n',
        encoding="utf-8",
    )
    (tmp_path / "package-lock.json").write_text(json.dumps({
        "packages": {
            "": {"name": "x", "version": "1.0.0"},
            "node_modules/demo-npm": {"version": "1.0.0"},
        }
    }), encoding="utf-8")
    provider = LocalAdvisoryProvider.from_path(_advisory_file(tmp_path))
    result = DependencyAdapter(provider).scan_path(tmp_path)
    by_target = {f.target: f for f in result.findings}
    assert by_target["pypi:demo-pkg"].status.value == "OPEN"
    assert by_target["npm:demo-npm"].status.value == "CONFIRMED"


def _advisory_file(tmp_path):
    path = tmp_path / "advisories.json"
    path.write_text(json.dumps({"advisories": [
        {"ecosystem": "pypi", "package": "demo-pkg", "affected": "<1.5",
         "fixed_version": "1.5", "advisory_id": "TEST-1"},
        {"ecosystem": "npm", "package": "demo-npm", "affected": "<1.1",
         "fixed_version": "1.1", "advisory_id": "TEST-2"},
    ]}), encoding="utf-8")
    return path


def test_version_logic():
    assert version_satisfies("1.2.3", ">=1.0,<2.0")
    assert version_satisfies("1.2.3", "^1.0.0")
    assert not version_satisfies("2.0.0", "^1.0.0")
    assert version_satisfies("1.2.9", "~1.2.3")
    assert specifiers_overlap(">=1.0,<2.0", "<1.5")
    assert not specifiers_overlap(">=2.0", "<1.5")


def test_code_benchmark_precision_recall():
    metrics = run_code_benchmark()
    assert metrics["precision"] == 1.0
    assert metrics["recall"] == 1.0
    assert metrics["true_positives"] == 9
    assert metrics["false_positives"] == 0
    assert metrics["false_negatives"] == 0


@pytest.mark.asyncio
async def test_unified_lifecycle_fixed_and_reopened(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    project = tmp_path / "project"
    project.mkdir()
    app = project / "app.py"
    app.write_text("eval(input())\n", encoding="utf-8")
    settings = load_settings(Path(__file__).parents[1] / "config.yaml")
    settings.database.path = str(tmp_path / "lifecycle.db")

    first = await run_code_scan(
        project, modes={"sast"}, settings=settings,
        project_id="demo", scan_id="code-1",
    )
    assert first.report["present_findings"] == 1
    assert first.findings[0].priority_score > 0
    assert first.findings[0].first_seen == first.findings[0].last_seen

    app.write_text("x = 1\n", encoding="utf-8")
    second = await run_code_scan(
        project, modes={"sast"}, settings=settings,
        project_id="demo", scan_id="code-2",
    )
    assert second.report["present_findings"] == 0
    assert second.report["fixed"] == 1
    assert second.findings[0].status.value == "FIXED"
    assert second.findings[0].first_seen == first.findings[0].first_seen

    app.write_text("eval(input())\n", encoding="utf-8")
    third = await run_code_scan(
        project, modes={"sast"}, settings=settings,
        project_id="demo", scan_id="code-3",
    )
    assert third.report["present_findings"] == 1
    assert third.report["reopened"] == 1
    assert third.findings[0].status.value == "REOPENED"
    assert third.findings[0].fingerprint == first.findings[0].fingerprint


def test_cli_scan_code_and_exit_codes(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    config = Path(__file__).parents[1] / "config.yaml"
    # Copy config and point DB into tmp through a local config file.
    text = config.read_text(encoding="utf-8")
    # Existing config may use data/ai_look.db; running in tmp keeps it isolated.
    (tmp_path / "config.yaml").write_text(text, encoding="utf-8")
    code = cli([
        "--config", str(tmp_path / "config.yaml"),
        "scan-code", str(fixture_dir()),
        "--advisory-db", str(fixture_dir() / "advisories.json"),
        "--json", str(tmp_path / "report.json"),
        "--csv", str(tmp_path / "report.csv"),
    ])
    assert code == 0
    report = json.loads((tmp_path / "report.json").read_text(encoding="utf-8"))
    assert report["present_findings"] == 9
    assert report["network_used"] is False
    assert "priority_score" in (tmp_path / "report.csv").read_text(encoding="utf-8")
    assert cli(["--config", str(tmp_path / "config.yaml"), "sast", str(tmp_path / "missing")]) == 2
