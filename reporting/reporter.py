"""JSON report exporter. HTML/PDF/CSV renderers can be added behind this interface."""
import csv
import json
from dataclasses import asdict, is_dataclass
from pathlib import Path
from core_engine import Finding
from adapters.adapter2.framework import DetectionCandidate
from adapters.adapter2.sqli_verification import candidate_fingerprint
from reporting.sarif import export_sarif as _export_sarif

class Reporter:
    def export_scan_result(self, result, path: str) -> None:
        """Export candidates and confirmed findings as distinct report sections."""
        candidates = []
        reports_by_candidate = {
            report.candidate_fingerprint: report
            for report in (
                list(getattr(result, "verification_reports", []))
                + list(getattr(result, "xss_verification_reports", []))
            )
            if getattr(report, "candidate_fingerprint", None)
        }
        for candidate in getattr(result, "candidates", []):
            item = asdict(candidate) if is_dataclass(candidate) else candidate
            if isinstance(candidate, DetectionCandidate):
                identity = candidate_fingerprint(candidate)
                item["candidate_fingerprint"] = identity
                report = reports_by_candidate.get(identity)
                item["verification_outcome"] = report.outcome.value if report else None
                item["verification_reason"] = report.reason if report else None
            candidates.append(item)
        coverage_records = []
        for record in getattr(result, "coverage_records", []):
            if hasattr(record, "model_dump"):
                coverage_records.append(record.model_dump(mode="json"))
            elif is_dataclass(record):
                coverage_records.append(asdict(record))
            else:
                coverage_records.append(record)
        verification_reports = []
        for report in getattr(result, "verification_reports", []):
            if hasattr(report, "model_dump"):
                verification_reports.append(report.model_dump(mode="json"))
            else:
                verification_reports.append(asdict(report) if is_dataclass(report) else report)
        xss_verification_reports = []
        for report in getattr(result, "xss_verification_reports", []):
            if hasattr(report, "model_dump"):
                xss_verification_reports.append(report.model_dump(mode="json"))
            else:
                xss_verification_reports.append(asdict(report) if is_dataclass(report) else report)
        generic_verification_reports = []
        for report in getattr(result, "generic_verification_reports", []):
            if hasattr(report, "model_dump"):
                generic_verification_reports.append(report.model_dump(mode="json"))
            else:
                generic_verification_reports.append(asdict(report) if is_dataclass(report) else report)
        assets = []
        for asset in getattr(result, "assets", []):
            if hasattr(asset, "to_dict"):
                assets.append(asset.to_dict())
            elif is_dataclass(asset):
                assets.append(asdict(asset))
            else:
                assets.append(asset)
        exploration_ledger = getattr(result, "exploration_ledger", {})
        payload = {
            "findings": [finding.model_dump(mode="json") for finding in result.findings],
            "candidates": candidates,
            "coverage_records": coverage_records,
            "verification_reports": verification_reports,
            "xss_verification_reports": xss_verification_reports,
            "generic_verification_reports": generic_verification_reports,
            "assets": assets,
            "exploration_ledger": exploration_ledger,
            "enrichment": getattr(result, "enrichment_summary", {}),
            "discovery": getattr(result, "discovery_summary", {}),
            "planner_context": getattr(result, "planner_context", {}),
            "coverage_outcome": result.coverage_outcome.value,
            "reason": result.reason,
            "evidence_count": result.evidence_count,
        }
        Path(path).write_text(json.dumps(payload, indent=2, default=str), encoding="utf-8")

    def export_json(self, findings: list[Finding], path: str) -> None:
        Path(path).write_text(json.dumps([f.model_dump(mode="json") for f in findings], indent=2), encoding="utf-8")

    def export_csv(self, findings: list[Finding], path: str) -> None:
        fields = ["id", "type", "target", "parameter", "method", "severity", "confidence", "cvss_score", "risk_score", "priority_score", "priority_reasons", "status", "observation_status", "cwe_id", "fingerprint", "source", "first_seen", "last_seen", "remediation", "ml_class", "ml_confidence", "ml_class_suggestions", "ml_cwe_suggestions", "ml_false_positive_risk", "ml_priority_adjustment", "ml_model_version", "rag_citations", "lookup_available", "injection_flags"]
        with open(path, "w", newline="", encoding="utf-8") as handle:
            writer = csv.DictWriter(handle, fieldnames=fields)
            writer.writeheader()
            for f in findings:
                row = f.model_dump()
                row["severity"] = f.severity.value
                row["status"] = f.status.value
                row["observation_status"] = f.observation_status.value
                row["priority_reasons"] = "; ".join(f.priority_reasons)
                row["ml_class_suggestions"] = json.dumps(f.ml_class_suggestions[:3])
                row["ml_cwe_suggestions"] = json.dumps(f.ml_cwe_suggestions[:3])
                enrichment = f.enrichment or {}
                row["rag_citations"] = "; ".join(
                    str(c.get("citation_id")) for c in (enrichment.get("rag") or {}).get("citations") or []
                )
                row["lookup_available"] = json.dumps({
                    name: bool((res or {}).get("available"))
                    for name, res in ((enrichment.get("lookup") or {}).get("results") or {}).items()
                    if isinstance(res, dict)
                })
                row["injection_flags"] = "; ".join(enrichment.get("injection_flags") or [])
                writer.writerow({key: row.get(key) for key in fields})

    def export_sarif(
        self,
        findings: list[Finding],
        path: str,
        *,
        candidates_count: int = 0,
        coverage_count: int = 0,
    ) -> dict:
        return _export_sarif(
            findings,
            path,
            candidates_count=candidates_count,
            coverage_count=coverage_count,
        )


    def export_html(self, findings: list[Finding], path: str, *, title: str = "AI Look Report") -> None:
        """Self-contained HTML report; all finding text is HTML-escaped."""
        import html as _html

        def esc(value) -> str:
            return _html.escape(str(value if value is not None else ""), quote=True)

        rows = []
        for f in findings:
            enrichment = f.enrichment or {}
            citations = "; ".join(
                esc(c.get("citation_id")) for c in (enrichment.get("rag") or {}).get("citations") or []
            )
            rows.append(
                "<tr>"
                f"<td>{esc(f.type)}</td><td>{esc(f.status.value)}</td>"
                f"<td>{esc(f.severity.value)}</td><td>{esc(f.cwe_id or '')}</td>"
                f"<td>{esc(f.target)}</td><td>{esc(f.parameter)}</td>"
                f"<td>{esc(f.priority_score)}</td>"
                f"<td>{esc(f.ml_class or '')} ({esc(f.ml_confidence if f.ml_confidence is not None else '')})</td>"
                f"<td>{citations}</td>"
                f"<td>{esc(f.remediation)}</td>"
                "</tr>"
            )
        document = (
            "<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'>"
            f"<title>{esc(title)}</title>"
            "<style>body{font-family:system-ui,sans-serif;margin:2rem}"
            "table{border-collapse:collapse;width:100%}"
            "th,td{border:1px solid #ccc;padding:.4rem;text-align:left;vertical-align:top}"
            "</style></head><body>"
            f"<h1>{esc(title)}</h1>"
            "<p>Deterministic verification decides status/severity/CWE/CVSS. "
            "ML/RAG/LLM output is advisory only.</p>"
            "<table><thead><tr><th>Type</th><th>Status</th><th>Severity</th>"
            "<th>CWE</th><th>Target</th><th>Parameter</th><th>Priority</th>"
            "<th>ML advisory</th><th>RAG citations</th><th>Remediation</th>"
            "</tr></thead><tbody>" + "".join(rows) + "</tbody></table></body></html>"
        )
        Path(path).write_text(document, encoding="utf-8")
