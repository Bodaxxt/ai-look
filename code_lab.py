"""Deterministic SAST/SCA lab benchmark using checked-in fixtures."""
from __future__ import annotations

import time
from pathlib import Path

from adapters.adapter1.deps import DependencyAdapter, LocalAdvisoryProvider
from adapters.adapter1.sast import SASTAdapter

EXPECTED = {
    ("SAST-HARDCODED-SECRET", "vulnerable.py"),
    ("SAST-SQL-INJECTION", "vulnerable.py"),
    ("SAST-COMMAND-INJECTION", "vulnerable.py"),
    ("SAST-CODE-INJECTION", "vulnerable.py"),
    ("SAST-UNSAFE-DESERIALIZATION", "vulnerable.py"),
    ("SAST-PATH-TRAVERSAL", "vulnerable.py"),
    ("SAST-SSRF", "vulnerable.py"),
    ("SCA-VULNERABLE-DEPENDENCY", "pypi:fixture-vulnerable-package"),
    ("SCA-VULNERABLE-DEPENDENCY", "npm:fixture-npm-package"),
}


def fixture_dir() -> Path:
    return Path(__file__).parent / "tests" / "fixtures" / "code_lab"


def run_code_benchmark(path: str | Path | None = None) -> dict:
    root = Path(path) if path else fixture_dir()
    started = time.perf_counter()
    sast = SASTAdapter().scan_path(root)
    provider = LocalAdvisoryProvider.from_path(root / "advisories.json")
    sca = DependencyAdapter(provider).scan_path(root)
    findings = sast.findings + sca.findings
    actual = {(finding.type, finding.target) for finding in findings}
    tp = len(EXPECTED.intersection(actual))
    fp = len(actual - EXPECTED)
    fn = len(EXPECTED - actual)
    return {
        "precision": tp / (tp + fp) if tp + fp else 0.0,
        "recall": tp / (tp + fn) if tp + fn else 0.0,
        "true_positives": tp,
        "false_positives": fp,
        "false_negatives": fn,
        "findings": len(findings),
        "files_scanned": sast.files_scanned,
        "manifests_scanned": sca.manifests_scanned,
        "dependencies": len(sca.dependencies),
        "duration_seconds": round(time.perf_counter() - started, 3),
        "network_used": False,
        "target_code_executed": False,
        "actual": sorted([list(item) for item in actual]),
        "expected": sorted([list(item) for item in EXPECTED]),
    }
