"""Unified advisory enrichment for every AI Look finding path.

One pipeline feeds DAST (assess/mission/retest/authz/HAR/Nuclei), SAST and
SCA findings through the same advisory layers:

1. classical ML triage (class/CWE suggestions, bounded priority adjustment);
2. authoritative direct lookup (CVE/CWE/KEV/EPSS/OSV) for identifiers that
   are already on the finding -- never for ML-suggested identifiers;
3. ML-guided hybrid RAG retrieval with citations.

Invariants: deterministic verification owns status/severity/CWE/CVSS/
fingerprint; enrichment never deletes, confirms or reclassifies a finding.
Evidence and retrieved text stay untrusted and are flagged for prompt
injection. Lookup defaults to cache-only (offline) so enrichment performs
no network access unless explicitly configured.
"""
from __future__ import annotations

import copy
import hashlib
import json
import re
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence

from ai_security import detect_prompt_injection

ENRICHMENT_VERSION = "unified-enrichment-v1"
AUTHORITY_FIELDS = ("status", "severity", "cwe_id", "cve_id", "cvss_score", "fingerprint")
_REPO_ROOT = Path(__file__).resolve().parent
_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.IGNORECASE)
_OSV_RE = re.compile(r"\b(?:GHSA|PYSEC|OSV)-[A-Za-z0-9-]+\b", re.IGNORECASE)


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


@dataclass
class EnrichmentOptions:
    enabled: bool = True
    use_ml: bool = True
    use_rag: bool = True
    # "off" | "cache" (offline, cache-only) | "network" (live authoritative)
    lookup_mode: str = "cache"
    top_k: int = 5
    max_findings: int = 500
    model_path: str = "models/ml_triage.json"
    rag_index_path: str = "data/rag-index.json"
    knowledge_cache_dir: str = "data/knowledge-cache"
    knowledge_timeout: float = 20.0
    workspace_root: Optional[str] = None

    @classmethod
    def from_settings(cls, settings: Any) -> "EnrichmentOptions":
        cfg = getattr(settings, "enrichment", None)
        ml = getattr(settings, "ml", None)
        rag = getattr(settings, "rag", None)
        knowledge = getattr(settings, "knowledge", None)
        if cfg is None:
            return cls(
                model_path=getattr(ml, "model_path", cls.model_path),
                rag_index_path=getattr(rag, "index_path", cls.rag_index_path),
                top_k=int(getattr(rag, "top_k", cls.top_k)),
                knowledge_cache_dir=getattr(knowledge, "cache_dir", cls.knowledge_cache_dir),
            )
        return cls(
            enabled=bool(cfg.enabled),
            use_ml=bool(cfg.ml),
            use_rag=bool(cfg.rag),
            lookup_mode=str(cfg.lookup),
            top_k=int(getattr(rag, "top_k", cls.top_k)),
            max_findings=int(cfg.max_findings),
            model_path=getattr(ml, "model_path", cls.model_path),
            rag_index_path=getattr(rag, "index_path", cls.rag_index_path),
            knowledge_cache_dir=getattr(knowledge, "cache_dir", cls.knowledge_cache_dir),
            knowledge_timeout=float(getattr(knowledge, "timeout_seconds", cls.knowledge_timeout)),
        )

    def _resolve(self, value: str) -> Path:
        path = Path(value)
        if path.is_absolute():
            return path
        root = Path(self.workspace_root) if self.workspace_root else _REPO_ROOT
        candidate = root / path
        if candidate.exists() or root == _REPO_ROOT:
            return candidate
        return _REPO_ROOT / path


def _trim_lookup(result: Dict[str, Any]) -> Dict[str, Any]:
    """Drop raw payloads; keep facts + provenance only."""
    return {
        "source": result.get("source"),
        "identifier": result.get("identifier"),
        "available": bool(result.get("available")),
        "facts": result.get("facts") or {},
        "provenance": result.get("provenance") or {},
        "reason": result.get("reason"),
    }


def _trim_citation(row: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "citation_id": row.get("citation_id"),
        "doc_id": row.get("doc_id"),
        "cwe_ids": list(row.get("cwe_ids") or []),
        "title": row.get("title"),
        "text": str(row.get("text") or "")[:900],
        "score": row.get("score"),
        "source": row.get("source"),
        "source_url": row.get("source_url"),
        "license": row.get("license"),
        "injection_flags": list(row.get("injection_flags") or []),
        "matched_queries": [
            {"origin": m.get("origin"), "weight": m.get("weight"), "rank": m.get("rank")}
            for m in (row.get("matched_queries") or [])
        ],
        "untrusted": True,
    }


class FindingEnricher:
    """Lazy, fail-soft enrichment. Missing model/index degrades honestly."""

    def __init__(self, options: Optional[EnrichmentOptions] = None, *,
                 ml_triage: Any = None, rag_index: Any = None, knowledge: Any = None):
        self.options = options or EnrichmentOptions()
        self._ml = ml_triage
        self._ml_tried = ml_triage is not None
        self._rag = rag_index
        self._rag_tried = rag_index is not None
        self._rag_source = "injected" if rag_index is not None else None
        self._knowledge = knowledge
        self._knowledge_tried = knowledge is not None
        self.errors: List[str] = []

    # ------------------------------------------------------------ lazy parts
    @property
    def ml(self):
        if not self.options.use_ml:
            return None
        if not self._ml_tried:
            self._ml_tried = True
            try:
                from ml_triage import MLTriage
                self._ml = MLTriage.try_from_path(str(self.options._resolve(self.options.model_path)))
                if self._ml is None:
                    self.errors.append("ml_model_unavailable")
            except Exception as exc:  # fail soft, never block scanning
                self.errors.append(f"ml_load_failed:{type(exc).__name__}")
        return self._ml

    @property
    def rag(self):
        if not self.options.use_rag:
            return None
        if not self._rag_tried:
            self._rag_tried = True
            try:
                from rag import RagIndex, seed_documents
                index_path = self.options._resolve(self.options.rag_index_path)
                if index_path.is_file():
                    self._rag = RagIndex.load(str(index_path))
                    self._rag_source = f"index:{index_path.name}"
                else:
                    self._rag = RagIndex.build(seed_documents())
                    self._rag_source = "seed_documents"
            except Exception as exc:
                self.errors.append(f"rag_load_failed:{type(exc).__name__}")
                self._rag = None
        return self._rag

    @property
    def knowledge(self):
        if self.options.lookup_mode == "off":
            return None
        if not self._knowledge_tried:
            self._knowledge_tried = True
            try:
                from knowledge import KnowledgeService
                self._knowledge = KnowledgeService(
                    cache_dir=str(self.options._resolve(self.options.knowledge_cache_dir)),
                    offline=self.options.lookup_mode != "network",
                    timeout=self.options.knowledge_timeout,
                )
            except Exception as exc:
                self.errors.append(f"knowledge_load_failed:{type(exc).__name__}")
        return self._knowledge

    # -------------------------------------------------------------- metadata
    def model_metadata(self) -> Dict[str, Any]:
        path = self.options._resolve(self.options.model_path)
        meta: Dict[str, Any] = {
            "model_path": str(path),
            "available": path.is_file(),
            "advisory_only": True,
        }
        if path.is_file():
            try:
                payload = json.loads(path.read_text(encoding="utf-8"))
                meta["version"] = payload.get("version") or payload.get("model_version")
                meta["metrics"] = payload.get("metrics") or {}
                meta["dataset"] = payload.get("dataset") or {}
                meta["safety"] = payload.get("safety") or {}
                meta["created_at"] = payload.get("created_at")
                meta["class_labels"] = len((payload.get("class_model") or {}).get("labels") or [])
                meta["cwe_labels"] = len((payload.get("cwe_model") or {}).get("labels") or [])
                meta["sha256"] = hashlib.sha256(path.read_bytes()).hexdigest()
                meta["size_bytes"] = path.stat().st_size
            except Exception as exc:
                meta["error"] = f"metadata_unreadable:{type(exc).__name__}"
        ml = self.ml
        if ml is not None:
            meta["loaded"] = True
            meta["version"] = meta.get("version") or getattr(ml, "version", None)
        else:
            meta["loaded"] = False
        return meta

    def status(self) -> Dict[str, Any]:
        return {
            "version": ENRICHMENT_VERSION,
            "enabled": self.options.enabled,
            "ml_enabled": bool(self.options.use_ml and self.ml is not None),
            "rag_enabled": bool(self.options.use_rag and self.rag is not None),
            "rag_source": self._rag_source,
            "lookup_mode": self.options.lookup_mode,
            "llm_enabled": False,
            "llm_opt_in": "--use-llm",
            "authoritative_decision_maker": "deterministic_verification",
            "ml_llm_advisory_only": True,
            "errors": list(self.errors),
            "model": self.model_metadata(),
        }

    # ------------------------------------------------------------- core flow
    def _lookup_for(self, finding: Dict[str, Any]) -> Dict[str, Any]:
        service = self.knowledge
        if service is None:
            return {"mode": self.options.lookup_mode, "results": {}}
        cwe = str(finding.get("cwe_id") or finding.get("cwe") or "").upper()
        cve = str(finding.get("cve_id") or "").upper()
        if not cve:
            match = _CVE_RE.search(json.dumps(finding.get("evidence") or [], default=str))
            # Evidence text is untrusted: only explicit cve_id fields are
            # looked up, never identifiers mined from evidence.
            cve = ""
            _ = match
        osv = str(finding.get("osv_id") or "")
        results: Dict[str, Any] = {}
        try:
            if cwe.startswith("CWE-"):
                results["cwe"] = _trim_lookup(service.lookup_cwe(cwe))
            if cve.startswith("CVE-"):
                results["cve"] = _trim_lookup(service.lookup_cve(cve))
                results["kev"] = _trim_lookup(service.lookup_kev(cve))
                results["epss"] = _trim_lookup(service.lookup_epss(cve))
            if osv:
                results["osv"] = _trim_lookup(service.lookup_osv(osv))
        except Exception as exc:
            results["error"] = f"lookup_failed:{type(exc).__name__}"
        return {"mode": self.options.lookup_mode, "results": results}

    def enrich_dict(self, finding: Dict[str, Any], *, index: int = 0) -> Dict[str, Any]:
        """Return an enriched copy; authoritative fields verified unchanged."""
        from ml_rag_pipeline import annotate_finding_dict, retrieve_for_finding

        started = time.perf_counter()
        before = {f: copy.deepcopy(finding.get(f)) for f in AUTHORITY_FIELDS}
        annotated = annotate_finding_dict(finding, self.ml)
        if self.ml is not None and annotated.get("ml_class"):
            # Mirror MLTriage.annotate false-positive/priority logic for dicts.
            import math
            from types import SimpleNamespace
            from ml_triage import false_positive_features
            probe = SimpleNamespace(
                type=annotated.get("type"), status=annotated.get("status"),
                severity=annotated.get("severity"), source=annotated.get("source") or "",
                evidence=annotated.get("evidence") or [],
                confidence=annotated.get("confidence") or 0.0,
                cvss_score=annotated.get("cvss_score"), cwe_id=annotated.get("cwe_id"),
                parameter=annotated.get("parameter"),
            )
            features = false_positive_features(
                probe, float(annotated.get("ml_confidence") or 0.0), annotated.get("ml_class"))
            logit = self.ml.fp_intercept + sum(
                self.ml.fp_weights.get(k, 0.0) * v for k, v in features.items())
            fp_risk = 1.0 / (1.0 + math.exp(-max(-30.0, min(30.0, logit))))
            status = str(annotated.get("status") or "")
            if status in {"FIXED", "FALSE_POSITIVE", "CANDIDATE_UNVERIFIED"}:
                adjustment = 0.0 if status != "CANDIDATE_UNVERIFIED" else round(
                    max(-5.0, min(5.0, (0.5 - fp_risk) * 10.0)), 2)
            elif status in {"CONFIRMED", "REOPENED"}:
                adjustment = round(max(0.0, (0.5 - fp_risk) * 10.0), 2)
            else:
                adjustment = round(max(-5.0, min(5.0, (0.5 - fp_risk) * 10.0)), 2)
            annotated["ml_false_positive_risk"] = round(fp_risk, 6)
            annotated["ml_priority_adjustment"] = adjustment
            annotated["ml_reasons"] = [
                f"class={annotated.get('ml_class')} p={float(annotated.get('ml_confidence') or 0):.3f}",
                f"false_positive_risk={fp_risk:.3f} (experimental lab model)",
                f"priority_adjustment={adjustment:+.2f} (bounded; advisory only)",
            ]
        evidence = annotated.get("evidence") or []
        if isinstance(evidence, str):
            evidence = [evidence]
        injection_flags = sorted({
            flag
            for item in evidence[:10]
            for flag in detect_prompt_injection(str(item))
        })
        rag_block: Dict[str, Any] = {"enabled": False, "citations": [], "abstain": True}
        index_obj = self.rag
        if index_obj is not None:
            try:
                retrieval = retrieve_for_finding(
                    index_obj, annotated, top_k=self.options.top_k
                )
                rag_block = {
                    "enabled": True,
                    "source": self._rag_source,
                    "abstain": bool(retrieval.get("abstain")),
                    "latency_ms": retrieval.get("latency_ms"),
                    "citations": [_trim_citation(r) for r in retrieval.get("results") or []],
                    "queries": [
                        {"origin": q.get("origin"), "weight": q.get("weight")}
                        for q in retrieval.get("queries") or []
                    ],
                    "authority_order": retrieval.get("authority_order"),
                }
            except Exception as exc:
                rag_block = {"enabled": False, "citations": [], "abstain": True,
                             "error": f"rag_failed:{type(exc).__name__}"}
        ml_block = {
            "enabled": self.ml is not None,
            "advisory": True,
            "class": annotated.get("ml_class"),
            "confidence": annotated.get("ml_confidence"),
            "class_suggestions": annotated.get("ml_class_suggestions") or [],
            "cwe_suggestions": annotated.get("ml_cwe_suggestions") or [],
            "false_positive_risk": annotated.get("ml_false_positive_risk"),
            "priority_adjustment": annotated.get("ml_priority_adjustment", 0.0),
            "model_version": annotated.get("ml_model_version"),
            "reasons": annotated.get("ml_reasons") or [],
        }
        annotated["enrichment"] = {
            "version": ENRICHMENT_VERSION,
            "enriched_at": _utc_now(),
            "source_path": annotated.get("source") or "unknown",
            "ml": ml_block,
            "rag": rag_block,
            "lookup": self._lookup_for(annotated),
            "priority": {
                "score": annotated.get("priority_score"),
                "reasons": annotated.get("priority_reasons") or [],
                "ml_adjustment": annotated.get("ml_priority_adjustment", 0.0),
            },
            "injection_flags": injection_flags,
            "evidence_untrusted": True,
            "authoritative_fields_unchanged": True,
            "latency_ms": round((time.perf_counter() - started) * 1000, 3),
        }
        after = {f: annotated.get(f) for f in AUTHORITY_FIELDS}
        if before != after:
            raise AssertionError("enrichment changed authoritative finding fields")
        return annotated

    def enrich_dicts(self, findings: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
        if not self.options.enabled:
            return [copy.deepcopy(f) for f in findings]
        out: List[Dict[str, Any]] = []
        for idx, finding in enumerate(findings):
            if idx >= self.options.max_findings:
                item = copy.deepcopy(finding)
                item.setdefault("enrichment", {
                    "version": ENRICHMENT_VERSION, "skipped": "max_findings_budget",
                    "authoritative_fields_unchanged": True,
                })
                out.append(item)
                continue
            out.append(self.enrich_dict(finding, index=idx))
        return out

    def enrich_findings(self, findings: Sequence[Any]) -> List[Any]:
        """Enrich core Finding objects in place (PRESENT only by caller)."""
        if not self.options.enabled:
            return list(findings)
        dicts = [f.model_dump(mode="json") for f in findings]
        enriched = self.enrich_dicts(dicts)
        for finding, data in zip(findings, enriched):
            for key in (
                "ml_class", "ml_confidence", "ml_class_suggestions",
                "ml_cwe_suggestions", "ml_false_positive_risk",
                "ml_priority_adjustment", "ml_model_version", "ml_reasons",
            ):
                if key in data:
                    setattr(finding, key, data[key])
            # Bounded ML priority adjustment: confirmed findings never demoted.
            adjustment = float(data.get("ml_priority_adjustment") or 0.0)
            adjustment = max(-5.0, min(5.0, adjustment))
            status = str(getattr(finding.status, "value", finding.status))
            if status == "CONFIRMED" and adjustment < 0:
                adjustment = 0.0
            if adjustment:
                finding.priority_score = round(
                    max(0.0, min(100.0, float(finding.priority_score or 0.0) + adjustment)), 2
                )
                finding.ml_priority_adjustment = adjustment
                reason = f"ml_priority_adjustment:{adjustment:+.2f} (advisory)"
                if reason not in finding.priority_reasons:
                    finding.priority_reasons = list(finding.priority_reasons) + [reason]
            enrichment = data.get("enrichment") or {}
            enrichment["priority"] = {
                "score": finding.priority_score,
                "reasons": list(finding.priority_reasons),
                "ml_adjustment": finding.ml_priority_adjustment,
            }
            finding.enrichment = enrichment
        return list(findings)

    def enrich_candidates(self, candidates: Sequence[Any]) -> List[Any]:
        """Attach advisory enrichment to unverified candidates (never promotes)."""
        if not self.options.enabled or not candidates:
            return list(candidates)
        from dataclasses import asdict, replace

        dicts: List[Dict[str, Any]] = []
        for cand in candidates:
            item = asdict(cand) if hasattr(cand, "__dataclass_fields__") else dict(cand)
            item["type"] = item.get("finding_type") or item.get("type")
            item["status"] = "CANDIDATE_UNVERIFIED"
            evidence = item.get("evidence") or []
            item["evidence"] = [
                str(getattr(e, "summary", None) or getattr(e, "detail", None) or e)
                for e in evidence
            ] if not isinstance(evidence, list) or evidence and not isinstance(evidence[0], str) else evidence
            dicts.append(item)
        enriched = self.enrich_dicts(dicts)
        out = []
        for cand, data in zip(candidates, enriched):
            enrichment = data.get("enrichment") or {}
            enrichment["candidate_unverified"] = True
            enrichment["promotion"] = "deterministic_verification_only"
            if hasattr(cand, "__dataclass_fields__"):
                try:
                    out.append(replace(cand, enrichment=enrichment))
                    continue
                except TypeError:
                    pass
            out.append(cand)
        return out


_DEFAULT_ENRICHERS: Dict[str, FindingEnricher] = {}


def default_enricher(options: Optional[EnrichmentOptions] = None) -> FindingEnricher:
    opts = options or EnrichmentOptions()
    key = json.dumps({
        "enabled": opts.enabled, "ml": opts.use_ml, "rag": opts.use_rag,
        "lookup": opts.lookup_mode, "model": opts.model_path,
        "index": opts.rag_index_path, "cache": opts.knowledge_cache_dir,
        "root": opts.workspace_root,
    }, sort_keys=True)
    if key not in _DEFAULT_ENRICHERS:
        _DEFAULT_ENRICHERS[key] = FindingEnricher(opts)
    return _DEFAULT_ENRICHERS[key]


def planner_context(
    findings: Sequence[Dict[str, Any]],
    *,
    coverage: Optional[Sequence[Dict[str, Any]]] = None,
    ledger_summary: Optional[Dict[str, Any]] = None,
    app_graph_summary: Optional[Dict[str, Any]] = None,
    max_findings: int = 25,
) -> Dict[str, Any]:
    """Sanitized advisory context for planner/specialists/critic.

    Contains no raw evidence bodies, no secrets, and marks every ML/RAG item
    advisory/untrusted. Agents may propose; the policy gate decides.
    """
    items = []
    for finding in list(findings)[:max_findings]:
        enrichment = finding.get("enrichment") or {}
        ml = enrichment.get("ml") or {}
        rag = enrichment.get("rag") or {}
        items.append({
            "id": finding.get("id") or finding.get("fingerprint"),
            "type": finding.get("type"),
            "status": finding.get("status"),
            "severity": finding.get("severity"),
            "cwe_id": finding.get("cwe_id"),
            "target": str(finding.get("target") or "")[:200],
            "parameter": finding.get("parameter"),
            "priority_score": finding.get("priority_score"),
            "ml_advisory": {
                "class": ml.get("class") or finding.get("ml_class"),
                "confidence": ml.get("confidence") or finding.get("ml_confidence"),
                "top_k": (ml.get("class_suggestions") or finding.get("ml_class_suggestions") or [])[:3],
            },
            "rag_citations": [
                {"citation_id": c.get("citation_id"), "title": c.get("title"),
                 "injection_flags": c.get("injection_flags") or []}
                for c in (rag.get("citations") or [])[:3]
            ],
            "lookup_available": {
                name: bool((res or {}).get("available"))
                for name, res in ((enrichment.get("lookup") or {}).get("results") or {}).items()
                if isinstance(res, dict)
            },
            "injection_flags": enrichment.get("injection_flags") or [],
        })
    coverage_items = [
        {k: record.get(k) for k in ("test_family", "outcome", "finding_type", "reason")}
        for record in list(coverage or [])[:50]
        if isinstance(record, dict)
    ]
    return {
        "context_version": ENRICHMENT_VERSION,
        "authority": "deterministic_verification_only",
        "agents_may": "propose_only",
        "policy_gate_decides": True,
        "findings": items,
        "coverage": coverage_items,
        "ledger": ledger_summary or {},
        "app_graph": app_graph_summary or {},
        "untrusted_content_present": True,
    }
