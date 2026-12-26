"""Unified offline SAST/SCA orchestration on the core lifecycle."""
from __future__ import annotations

import json
import time
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from adapters.adapter1.deps import DependencyAdapter, LocalAdvisoryProvider
from adapters.adapter1.sast import SASTAdapter
from config import Settings
from core_engine import Finding, FindingsPipeline
from reporting.reporter import Reporter


@dataclass
class CodeScanResult:
    report: dict
    findings: list[Finding]
    json_path: Optional[str] = None
    csv_path: Optional[str] = None


async def run_code_scan(
    path: str | Path,
    *,
    modes: set[str],
    settings: Settings,
    project_id: str = "ai-look-code",
    scan_id: Optional[str] = None,
    advisory_db: str | Path | None = None,
    max_files: int = 2000,
    json_path: str | Path | None = None,
    csv_path: str | Path | None = None,
) -> CodeScanResult:
    """Run SAST and/or SCA and persist through FindingsPipeline.

    A completed, non-truncated scan marks previously known findings from the
    same sources as tested. Therefore a disappeared SAST/SCA finding becomes
    FIXED, and if it returns in a later scan it becomes REOPENED. Findings
    from other sources (for example DAST) are not touched.
    """
    started = time.perf_counter()
    target = Path(path)
    if not target.exists():
        raise FileNotFoundError(f"Code scan path does not exist: {path}")
    modes = {mode.lower() for mode in modes}
    unknown = modes - {"sast", "sca"}
    if unknown or not modes:
        raise ValueError(f"Unsupported code scan modes: {sorted(unknown)}")

    raw_findings: list[Finding] = []
    coverage: dict[str, dict] = {}
    truncated = False
    if "sast" in modes:
        sast = SASTAdapter(max_files=max_files).scan_path(target)
        raw_findings.extend(sast.findings)
        coverage["sast"] = sast.summary()
        truncated = truncated or sast.truncated
    if "sca" in modes:
        provider = LocalAdvisoryProvider.from_path(advisory_db)
        sca = DependencyAdapter(provider).scan_path(target)
        raw_findings.extend(sca.findings)
        coverage["sca"] = sca.summary()
        coverage["sca"]["dependencies_detail"] = [
            {
                "ecosystem": dep.ecosystem,
                "name": dep.name,
                "specifier": dep.specifier,
                "exact_version": dep.exact_version,
                "manifest": dep.manifest,
                "direct": dep.direct,
            }
            for dep in sca.dependencies
        ]
        truncated = truncated or sca.truncated

    sources = {mode.upper() for mode in modes}
    scan_id = scan_id or f"code-{uuid.uuid4().hex[:12]}"
    scan_date = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    if settings.database.path != ":memory:":
        Path(settings.database.path).parent.mkdir(parents=True, exist_ok=True)

    pipeline = FindingsPipeline.from_settings(settings)
    await pipeline.db_manager.connect()
    try:
        previous = await pipeline.db_manager.get_active_findings(project_id)
        tested = set()
        if not truncated:
            tested = {
                finding.fingerprint
                for finding in previous
                if finding.fingerprint
                and {s.strip() for s in finding.source.split(",")}.intersection(sources)
            }
        findings = await pipeline.process(
            project_id,
            scan_id,
            scan_date,
            tested,
            raw_findings,
            lifecycle_sources=sources,
        )
    finally:
        await pipeline.close()

    present = [f for f in findings if f.observation_status.value == "PRESENT"]
    report = {
        "scan_id": scan_id,
        "project_id": project_id,
        "target": str(target),
        "modes": sorted(modes),
        "network_used": False,
        "target_code_executed": False,
        "duration_seconds": round(time.perf_counter() - started, 3),
        "coverage": coverage,
        "findings": [f.model_dump(mode="json") for f in findings],
        "present_findings": len(present),
        "confirmed": sum(f.status.value == "CONFIRMED" for f in present),
        "candidates": sum(f.status.value == "OPEN" for f in present),
        "fixed": sum(f.status.value == "FIXED" for f in findings),
        "reopened": sum(f.status.value == "REOPENED" for f in present),
        "enrichment": (
            pipeline.enricher.status()
            if getattr(pipeline, "enricher", None) is not None
            else {"enabled": False}
        ),
    }
    reporter = Reporter()
    if json_path:
        destination = Path(json_path)
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text(json.dumps(report, indent=2, default=str), encoding="utf-8")
    if csv_path:
        destination = Path(csv_path)
        destination.parent.mkdir(parents=True, exist_ok=True)
        reporter.export_csv(findings, str(destination))
    return CodeScanResult(
        report=report,
        findings=findings,
        json_path=str(json_path) if json_path else None,
        csv_path=str(csv_path) if csv_path else None,
    )
