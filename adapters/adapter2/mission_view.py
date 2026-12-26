"""Operator UI Read-Model contract for Autonomous Missions (Phase 21, Section 10).

Enforces strict visual/semantic honesty invariants:
- Confirmed Findings remain strictly separated from DetectionCandidates.
- WAITING_APPROVAL tasks never appear in completed counts.
- Untested vulnerability families are explicitly listed so a COMPLETED mission
  never implies every vulnerability family was tested.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Tuple

from core_engine import Finding, ObservationStatus

from .framework import DetectionCandidate
from .mission import MissionEvent, MissionRecord, MissionTask, TaskState

_TRACKED_FAMILIES: Tuple[str, ...] = (
    "SQL_INJECTION",
    "XSS",
    "DOM_XSS",
    "COMMAND_INJECTION",
    "OPEN_REDIRECT",
    "CORS_MISCONFIGURATION",
    "CSRF_MISSING_PROTECTION",
    "SECURITY_MISCONFIGURATION",
    "GRAPHQL_INTROSPECTION_EXPOSED",
    "GRAPHQL_AUTHORIZATION_WEAKNESS",
    "BROKEN_OBJECT_LEVEL_AUTHORIZATION",
    "BROKEN_FUNCTION_LEVEL_AUTHORIZATION",
    "BROKEN_AUTHENTICATION",
    "EXCESSIVE_DATA_EXPOSURE",
    "MISSING_RATE_LIMITING",
    "MASS_ASSIGNMENT",
    "SSRF",
    "LOCAL_FILE_INCLUSION",
    "PATH_TRAVERSAL",
    "EXPOSED_SYNTHETIC_CREDENTIAL",
)


@dataclass(frozen=True)
class MissionDashboardReadModel:
    mission_overview: Dict[str, Any]
    task_dag: Tuple[Dict[str, Any], ...]
    asset_summary: Dict[str, Any]
    coverage_honesty: Dict[str, Any]
    worker_activity: Tuple[Dict[str, Any], ...]
    model_usage: Dict[str, Any]
    waiting_approvals: Tuple[Dict[str, Any], ...]
    confirmed_findings: Tuple[Dict[str, Any], ...]
    unverified_candidates: Tuple[Dict[str, Any], ...]
    identities: Tuple[Dict[str, Any], ...]
    recovery_history: Tuple[Dict[str, Any], ...]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "mission_overview": dict(self.mission_overview),
            "task_dag": list(self.task_dag),
            "asset_summary": dict(self.asset_summary),
            "coverage_honesty": dict(self.coverage_honesty),
            "worker_activity": list(self.worker_activity),
            "model_usage": dict(self.model_usage),
            "waiting_approvals": list(self.waiting_approvals),
            "confirmed_findings": list(self.confirmed_findings),
            "unverified_candidates": list(self.unverified_candidates),
            "identities": list(self.identities),
            "recovery_history": list(self.recovery_history),
        }


def build_mission_dashboard_snapshot(
    *,
    mission: MissionRecord,
    tasks: Sequence[MissionTask],
    events: Sequence[MissionEvent],
    assets: Sequence[Any] = (),
    tested_families: Sequence[str] = (),
    findings: Sequence[Finding] = (),
    candidates: Sequence[DetectionCandidate] = (),
    requests_used: int = 0,
    identities: Sequence[Dict[str, Any]] = (),
    model_summary: Optional[Dict[str, Any]] = None,
) -> MissionDashboardReadModel:
    tested_set = {str(f).upper() for f in tested_families}
    untested = sorted(f for f in _TRACKED_FAMILIES if f not in tested_set)

    waiting = tuple(
        {
            "task_id": t.task_id,
            "capability": t.capability,
            "worker_role": t.worker_role,
            "reason": t.last_error or "operator approval required",
            "state": t.state.value,
        }
        for t in tasks
        if t.state == TaskState.WAITING_APPROVAL
    )
    active = tuple(
        {
            "task_id": t.task_id,
            "worker_role": t.worker_role,
            "capability": t.capability,
            "state": t.state.value,
            "attempt_count": t.attempt_count,
            "requests_spent": t.requests_spent,
        }
        for t in tasks
        if t.state in (TaskState.LEASED, TaskState.RUNNING)
    )
    confirmed = tuple(
        {
            "fingerprint": f.fingerprint or f.id,
            "type": f.type,
            "target": f.target,
            "parameter": f.parameter,
            "severity": f.severity.value,
            "status": f.status.value,
            "observation_status": f.observation_status.value,
            "cwe_id": f.cwe_id,
            "priority_score": f.priority_score,
            "priority_reasons": list(f.priority_reasons),
            "ml_class": f.ml_class,
            "ml_confidence": f.ml_confidence,
            "enrichment": f.enrichment or {},
        }
        for f in findings
        if f.observation_status == ObservationStatus.PRESENT
    )
    cand_items = tuple(
        {
            "finding_type": c.finding_type,
            "target": c.target,
            "parameter": c.parameter,
            "technique": c.technique,
            "confidence": c.confidence,
            "promoted": False,
            "enrichment": getattr(c, "enrichment", {}) or {},
        }
        for c in candidates
    )
    recovery_events = tuple(
        e.to_dict() for e in events if e.event_type in ("TASK_RECOVERED", "MISSION_TRANSITION")
    )
    counts_by_type: Dict[str, int] = {}
    for a in assets:
        atype = getattr(getattr(a, "asset_type", None), "value", str(type(a).__name__))
        counts_by_type[atype] = counts_by_type.get(atype, 0) + 1

    completed_count = sum(1 for t in tasks if t.state == TaskState.COMPLETED)
    return MissionDashboardReadModel(
        mission_overview={
            "mission_id": mission.mission_id,
            "project_id": mission.project_id,
            "scan_id": mission.scan_id,
            "target_url": mission.target_url,
            "objective": mission.objective,
            "status": mission.status.value,
            "active_cycle": mission.active_cycle,
            "requests_used": requests_used,
            "max_request_budget": mission.max_request_budget,
            "checkpoint_seq": mission.checkpoint_seq,
            "recovery_count": mission.recovery_count,
            "tasks_total": len(tasks),
            "tasks_completed": completed_count,
            "tasks_waiting_approval": len(waiting),
            "all_families_tested": len(untested) == 0,
        },
        task_dag=tuple(
            {
                "task_id": t.task_id,
                "title": t.title,
                "capability": t.capability,
                "worker_role": t.worker_role,
                "state": t.state.value,
                "depends_on": list(t.depends_on),
                "priority": t.priority,
                "requests_spent": t.requests_spent,
                "last_error": t.last_error,
            }
            for t in tasks
        ),
        asset_summary={"total_assets": len(assets), "by_type": dict(sorted(counts_by_type.items()))},
        coverage_honesty={
            "tested_families": sorted(tested_set),
            "untested_families": untested,
            "partial_coverage_warning": bool(untested),
        },
        worker_activity=active,
        model_usage={
            "tokens_used": mission.tokens_used,
            "cost_usd_used": mission.cost_usd_used,
            "max_token_budget": mission.max_token_budget,
            "max_cost_usd": mission.max_cost_usd,
            "router_summary": dict(model_summary or {}),
        },
        waiting_approvals=waiting,
        confirmed_findings=confirmed,
        unverified_candidates=cand_items,
        identities=tuple(dict(i) for i in identities),
        recovery_history=recovery_events,
    )
