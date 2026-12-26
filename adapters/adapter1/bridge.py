"""Adapter-1 bridge: real SAST/SCA into Hamza's hint/ledger/lifecycle world.

Previously Adapter 1 was interfaces plus a SARIF source-hint bridge. This
module runs Abdallah's deterministic SAST/SCA, converts results to
SourceHintBundle hints for DAST prioritization, and ingests the findings
themselves into an AssessmentOrchestrator (lifecycle + ledger + enrichment
at finalize). Target code is never executed; SCA is offline by default.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

from core_engine import Finding

from .deps import DependencyAdapter, LocalAdvisoryProvider
from .sast import SASTAdapter


def run_code_analysis(
    path: str | Path,
    *,
    modes: Sequence[str] = ("sast", "sca"),
    advisory_db: str | Path | None = None,
    max_files: int = 2000,
) -> Dict[str, Any]:
    target = Path(path)
    if not target.exists():
        raise FileNotFoundError(f"code path does not exist: {path}")
    findings: List[Finding] = []
    coverage: Dict[str, Any] = {}
    if "sast" in modes:
        result = SASTAdapter(max_files=max_files).scan_path(target)
        findings.extend(result.findings)
        coverage["sast"] = result.summary()
    if "sca" in modes:
        provider = LocalAdvisoryProvider.from_path(advisory_db)
        result = DependencyAdapter(provider).scan_path(target)
        findings.extend(result.findings)
        coverage["sca"] = result.summary()
    return {"findings": findings, "coverage": coverage,
            "network_used": False, "target_code_executed": False}


def findings_to_source_hints(findings: Sequence[Finding]):
    """Convert code findings to Hamza SourceHintBundle (DAST hints only)."""
    from adapters.adapter2.source_hints import SourceHint, SourceHintBundle

    hints = []
    for finding in findings:
        hints.append(SourceHint(
            rule_id=finding.type,
            vuln_class=finding.type.upper(),
            route_path="/",
            parameter=finding.parameter,
            method="GET",
            source_file=finding.target,
            source_line=_line_from_evidence(finding),
            message="; ".join(finding.evidence[:2])[:500],
            confidence=float(finding.confidence),
        ))
    return SourceHintBundle(bundle_id="adapter1-live", source_tool="Adapter1-SAST-SCA",
                            hints=tuple(hints))


def _line_from_evidence(finding: Finding) -> Optional[int]:
    for item in finding.evidence:
        for part in str(item).split(";"):
            part = part.strip()
            if part.startswith("line="):
                try:
                    return int(part.split("=", 1)[1])
                except ValueError:
                    return None
    return None


def ingest_into_orchestrator(orchestrator: Any, path: str | Path, **kwargs: Any) -> Dict[str, Any]:
    analysis = run_code_analysis(path, **kwargs)
    summary = orchestrator.ingest_code_findings(
        analysis["findings"], coverage_summary=analysis["coverage"],
        source_label="adapter1-sast-sca",
    )
    summary["hints"] = len(findings_to_source_hints(analysis["findings"]).hints)
    summary["network_used"] = False
    summary["target_code_executed"] = False
    return summary
