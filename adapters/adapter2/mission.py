"""Autonomous Mission Controller with persistent DAG tasks, CAS leases, and crash recovery (Phase 21).

Evolves the bounded Planner/WorkerCoordinator into a durable, mission-oriented
execution system without creating a second assessment engine:
- All network execution stays inside ToolRegistry -> ScopeEngine -> BudgetManager -> RequestEngine.
- All findings stay owned by Core FindingsPipeline.
- AI models may propose task priorities, but deterministic policy validates every plan.
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import secrets
import threading
import time
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta, timezone
from enum import Enum
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

import aiosqlite

from .approvals import ApprovalDecision, ApprovalLevel, ApprovalRequest
from .assets import AssetInventory, AssetScopeStatus, AssetType
from .budget import BudgetManager, InvalidBudgetOriginError
from .data_envelope import sanitize_utf8_text
from .ledger import ExplorationLedger, LedgerNodeKind
from .models import TestOutcome
from .session import AssessmentLedgerStore, AssessmentSession
from .tool_registry import ToolExecutionContext, ToolExecutionResult, ToolRegistry


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _utc_iso(dt: Optional[datetime] = None) -> str:
    val = (dt or _utc_now()).astimezone(timezone.utc)
    return val.isoformat(timespec="microseconds").replace("+00:00", "Z")


def _parse_utc(value: Optional[str]) -> Optional[datetime]:
    if not value:
        return None
    parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


class MissionError(RuntimeError):
    """Base error for Mission Controller operations."""


class InvalidMissionTransitionError(MissionError):
    """Raised on an illegal or post-terminal mission state transition."""


class TaskDependencyCycleError(MissionError):
    """Raised when adding a task creates a cycle in the task DAG."""


class StaleFencingTokenError(MissionError):
    """Raised when a worker attempts to mutate a task with a stale/wrong token."""


class ScopePolicyDriftError(MissionError):
    """Raised when resuming a mission under a different scope policy digest."""


class MissionStatus(str, Enum):
    CREATED = "CREATED"
    AUTHORIZATION_REQUIRED = "AUTHORIZATION_REQUIRED"
    READY = "READY"
    RUNNING = "RUNNING"
    PAUSED = "PAUSED"
    WAITING_APPROVAL = "WAITING_APPROVAL"
    BLOCKED = "BLOCKED"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"
    CANCELLED = "CANCELLED"
    INTERRUPTED = "INTERRUPTED"


_TERMINAL_MISSION_STATUSES: frozenset[MissionStatus] = frozenset({
    MissionStatus.COMPLETED,
    MissionStatus.FAILED,
    MissionStatus.CANCELLED,
})

_VALID_MISSION_TRANSITIONS: Dict[MissionStatus, frozenset[MissionStatus]] = {
    MissionStatus.CREATED: frozenset({
        MissionStatus.AUTHORIZATION_REQUIRED, MissionStatus.READY,
        MissionStatus.CANCELLED, MissionStatus.FAILED,
    }),
    MissionStatus.AUTHORIZATION_REQUIRED: frozenset({
        MissionStatus.READY, MissionStatus.BLOCKED,
        MissionStatus.CANCELLED, MissionStatus.FAILED,
    }),
    MissionStatus.READY: frozenset({
        MissionStatus.RUNNING, MissionStatus.PAUSED,
        MissionStatus.WAITING_APPROVAL, MissionStatus.BLOCKED,
        MissionStatus.COMPLETED, MissionStatus.CANCELLED, MissionStatus.FAILED,
    }),
    MissionStatus.RUNNING: frozenset({
        MissionStatus.PAUSED, MissionStatus.WAITING_APPROVAL,
        MissionStatus.BLOCKED, MissionStatus.COMPLETED,
        MissionStatus.FAILED, MissionStatus.CANCELLED, MissionStatus.INTERRUPTED,
    }),
    MissionStatus.PAUSED: frozenset({
        MissionStatus.READY, MissionStatus.RUNNING,
        MissionStatus.CANCELLED, MissionStatus.INTERRUPTED,
    }),
    MissionStatus.WAITING_APPROVAL: frozenset({
        MissionStatus.READY, MissionStatus.RUNNING,
        MissionStatus.BLOCKED, MissionStatus.CANCELLED,
        MissionStatus.PAUSED, MissionStatus.INTERRUPTED,
    }),
    MissionStatus.BLOCKED: frozenset({
        MissionStatus.READY, MissionStatus.WAITING_APPROVAL,
        MissionStatus.FAILED, MissionStatus.CANCELLED,
    }),
    MissionStatus.INTERRUPTED: frozenset({
        MissionStatus.READY, MissionStatus.PAUSED,
        MissionStatus.FAILED, MissionStatus.CANCELLED,
    }),
    MissionStatus.COMPLETED: frozenset(),
    MissionStatus.FAILED: frozenset(),
    MissionStatus.CANCELLED: frozenset(),
}


class TaskState(str, Enum):
    PENDING = "PENDING"
    READY = "READY"
    LEASED = "LEASED"
    RUNNING = "RUNNING"
    WAITING_APPROVAL = "WAITING_APPROVAL"
    BLOCKED = "BLOCKED"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"
    CANCELLED = "CANCELLED"


_TERMINAL_TASK_STATES: frozenset[TaskState] = frozenset({
    TaskState.COMPLETED,
    TaskState.FAILED,
    TaskState.CANCELLED,
})


def compute_scope_policy_digest(scope_engine: Any) -> str:
    """Compute a stable SHA-256 digest representing the authorized scope policy."""
    if scope_engine is None:
        return hashlib.sha256(b"NO_SCOPE").hexdigest()
    snapshot: Dict[str, Any] = {"type": type(scope_engine).__name__}
    for attr in (
        "allowed_hosts", "wildcard_subdomains", "allowed_schemes",
        "allowed_ports", "allowed_path_prefixes", "excluded_path_prefixes",
        "allowed_methods", "allowed_ips", "allowed_assessment_types",
        "approved_identities", "authorization_reference", "expires_at",
        "max_requests_budget", "max_concurrency",
    ):
        if hasattr(scope_engine, attr):
            val = getattr(scope_engine, attr)
            if isinstance(val, (set, frozenset)):
                snapshot[attr] = sorted(str(x) for x in val)
            elif isinstance(val, (list, tuple)):
                snapshot[attr] = [str(x) for x in val]
            else:
                snapshot[attr] = val
    raw = json.dumps(snapshot, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def compute_task_idempotency_key(
    mission_id: str,
    capability: str,
    asset_ids: Sequence[str],
    parameter: str = "",
    method: str = "GET",
    auth_role: str = "anonymous",
) -> str:
    """Canonical idempotency key preventing duplicate scheduling across agents."""
    payload = [
        mission_id,
        capability.strip(),
        sorted(str(a) for a in asset_ids),
        parameter.strip(),
        method.strip().upper(),
        auth_role.strip().lower(),
    ]
    return hashlib.sha256(
        json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    ).hexdigest()


@dataclass(frozen=True)
class MissionRecord:
    mission_id: str
    project_id: str
    scan_id: str
    target_url: str
    authorization_reference: str
    scope_policy_digest: str
    objective: str
    status: MissionStatus
    created_at: str
    updated_at: str
    active_cycle: int = 0
    max_request_budget: int = 100
    max_token_budget: int = 0
    max_cost_usd: float = 0.0
    time_budget_seconds: float = 600.0
    deadline_utc: Optional[str] = None
    tokens_used: int = 0
    cost_usd_used: float = 0.0
    coverage_summary: Dict[str, Any] = field(default_factory=dict)
    approval_requirements: Tuple[str, ...] = ()
    evidence_ids: Tuple[str, ...] = ()
    checkpoint_seq: int = 0
    recovery_count: int = 0
    last_checkpoint_reason: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "mission_id": self.mission_id,
            "project_id": self.project_id,
            "scan_id": self.scan_id,
            "target_url": self.target_url,
            "authorization_reference": self.authorization_reference,
            "scope_policy_digest": self.scope_policy_digest,
            "objective": self.objective,
            "status": self.status.value,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "active_cycle": self.active_cycle,
            "max_request_budget": self.max_request_budget,
            "max_token_budget": self.max_token_budget,
            "max_cost_usd": self.max_cost_usd,
            "time_budget_seconds": self.time_budget_seconds,
            "deadline_utc": self.deadline_utc,
            "tokens_used": self.tokens_used,
            "cost_usd_used": self.cost_usd_used,
            "coverage_summary": dict(self.coverage_summary),
            "approval_requirements": list(self.approval_requirements),
            "evidence_ids": list(self.evidence_ids),
            "checkpoint_seq": self.checkpoint_seq,
            "recovery_count": self.recovery_count,
            "last_checkpoint_reason": self.last_checkpoint_reason,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "MissionRecord":
        return cls(
            mission_id=str(data["mission_id"]),
            project_id=str(data["project_id"]),
            scan_id=str(data["scan_id"]),
            target_url=str(data["target_url"]),
            authorization_reference=str(data.get("authorization_reference") or ""),
            scope_policy_digest=str(data["scope_policy_digest"]),
            objective=str(data.get("objective") or ""),
            status=MissionStatus(data["status"]),
            created_at=str(data["created_at"]),
            updated_at=str(data["updated_at"]),
            active_cycle=int(data.get("active_cycle", 0)),
            max_request_budget=int(data.get("max_request_budget", 100)),
            max_token_budget=int(data.get("max_token_budget", 0)),
            max_cost_usd=float(data.get("max_cost_usd", 0.0)),
            time_budget_seconds=float(data.get("time_budget_seconds", 600.0)),
            deadline_utc=data.get("deadline_utc"),
            tokens_used=int(data.get("tokens_used", 0)),
            cost_usd_used=float(data.get("cost_usd_used", 0.0)),
            coverage_summary=dict(data.get("coverage_summary") or {}),
            approval_requirements=tuple(data.get("approval_requirements") or ()),
            evidence_ids=tuple(data.get("evidence_ids") or ()),
            checkpoint_seq=int(data.get("checkpoint_seq", 0)),
            recovery_count=int(data.get("recovery_count", 0)),
            last_checkpoint_reason=str(data.get("last_checkpoint_reason") or ""),
        )


@dataclass(frozen=True)
class MissionTask:
    task_id: str
    mission_id: str
    idempotency_key: str
    title: str
    rationale: str
    capability: str
    worker_role: str
    asset_ids: Tuple[str, ...] = ()
    parameter: str = ""
    method: str = "GET"
    auth_role: str = "anonymous"
    tool_input: Dict[str, Any] = field(default_factory=dict)
    depends_on: Tuple[str, ...] = ()
    evidence_prerequisites: Tuple[str, ...] = ()
    priority: int = 50
    estimated_requests: int = 1
    expected_info_gain: float = 0.5
    approval_level: ApprovalLevel = ApprovalLevel.AUTO
    max_retries: int = 1
    attempt_count: int = 0
    deadline_utc: Optional[str] = None
    state: TaskState = TaskState.PENDING
    lease_owner: Optional[str] = None
    fencing_token: Optional[str] = None
    lease_expires_at: Optional[str] = None
    requests_spent: int = 0
    completion_result: Dict[str, Any] = field(default_factory=dict)
    last_error: str = ""
    reopen_reason: str = ""
    created_at: str = ""
    updated_at: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "task_id": self.task_id,
            "mission_id": self.mission_id,
            "idempotency_key": self.idempotency_key,
            "title": self.title,
            "rationale": self.rationale,
            "capability": self.capability,
            "worker_role": self.worker_role,
            "asset_ids": list(self.asset_ids),
            "parameter": self.parameter,
            "method": self.method,
            "auth_role": self.auth_role,
            "tool_input": dict(self.tool_input),
            "depends_on": list(self.depends_on),
            "evidence_prerequisites": list(self.evidence_prerequisites),
            "priority": self.priority,
            "estimated_requests": self.estimated_requests,
            "expected_info_gain": self.expected_info_gain,
            "approval_level": self.approval_level.value,
            "max_retries": self.max_retries,
            "attempt_count": self.attempt_count,
            "deadline_utc": self.deadline_utc,
            "state": self.state.value,
            "lease_owner": self.lease_owner,
            "fencing_token": self.fencing_token,
            "lease_expires_at": self.lease_expires_at,
            "requests_spent": self.requests_spent,
            "completion_result": dict(self.completion_result),
            "last_error": self.last_error,
            "reopen_reason": self.reopen_reason,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "MissionTask":
        return cls(
            task_id=str(data["task_id"]),
            mission_id=str(data["mission_id"]),
            idempotency_key=str(data["idempotency_key"]),
            title=str(data["title"]),
            rationale=str(data.get("rationale") or ""),
            capability=str(data["capability"]),
            worker_role=str(data["worker_role"]),
            asset_ids=tuple(data.get("asset_ids") or ()),
            parameter=str(data.get("parameter") or ""),
            method=str(data.get("method") or "GET"),
            auth_role=str(data.get("auth_role") or "anonymous"),
            tool_input=dict(data.get("tool_input") or {}),
            depends_on=tuple(data.get("depends_on") or ()),
            evidence_prerequisites=tuple(data.get("evidence_prerequisites") or ()),
            priority=int(data.get("priority", 50)),
            estimated_requests=int(data.get("estimated_requests", 1)),
            expected_info_gain=float(data.get("expected_info_gain", 0.5)),
            approval_level=ApprovalLevel(data.get("approval_level", ApprovalLevel.AUTO.value)),
            max_retries=int(data.get("max_retries", 1)),
            attempt_count=int(data.get("attempt_count", 0)),
            deadline_utc=data.get("deadline_utc"),
            state=TaskState(data.get("state", TaskState.PENDING.value)),
            lease_owner=data.get("lease_owner"),
            fencing_token=data.get("fencing_token"),
            lease_expires_at=data.get("lease_expires_at"),
            requests_spent=int(data.get("requests_spent", 0)),
            completion_result=dict(data.get("completion_result") or {}),
            last_error=str(data.get("last_error") or ""),
            reopen_reason=str(data.get("reopen_reason") or ""),
            created_at=str(data.get("created_at") or ""),
            updated_at=str(data.get("updated_at") or ""),
        )


@dataclass(frozen=True)
class MissionEvent:
    event_id: int
    mission_id: str
    event_type: str
    timestamp: str
    task_id: Optional[str] = None
    actor: str = "MissionController"
    summary: str = ""
    details: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "event_id": self.event_id,
            "mission_id": self.mission_id,
            "event_type": self.event_type,
            "timestamp": self.timestamp,
            "task_id": self.task_id,
            "actor": self.actor,
            "summary": self.summary,
            "details": dict(self.details),
        }


@dataclass(frozen=True)
class MissionRunSummary:
    mission: MissionRecord
    tasks_total: int
    tasks_completed: int
    tasks_failed: int
    tasks_blocked: int
    tasks_waiting_approval: int
    tasks_cancelled: int
    requests_used: int
    recovered_tasks: int
    events_count: int


def _validate_transition(current: MissionStatus, target: MissionStatus) -> None:
    if current == target:
        return
    allowed = _VALID_MISSION_TRANSITIONS.get(current, frozenset())
    if target not in allowed:
        raise InvalidMissionTransitionError(
            f"illegal mission transition {current.value} -> {target.value}"
        )


def _detect_cycle(tasks: Dict[str, MissionTask], new_task_id: str, new_deps: Sequence[str]) -> bool:
    """Return True if adding edge new_task_id -> new_deps introduces a DAG cycle."""
    adj: Dict[str, Tuple[str, ...]] = {tid: t.depends_on for tid, t in tasks.items()}
    adj[new_task_id] = tuple(new_deps)
    visiting: Set[str] = set()
    visited: Set[str] = set()

    def dfs(node: str) -> bool:
        if node in visiting:
            return True
        if node in visited:
            return False
        visiting.add(node)
        for dep in adj.get(node, ()):
            if dep in adj and dfs(dep):
                return True
        visiting.remove(node)
        visited.add(node)
        return False

    return dfs(new_task_id)


class MissionStore:
    """Durable SQLite persistence for missions, DAG tasks, leases, checkpoints, and events."""

    def __init__(self, db_path: str = "lifecycle.db") -> None:
        self.db_path = db_path
        self.conn: Optional[aiosqlite.Connection] = None
        self._lock = asyncio.Lock()

    async def connect(self) -> None:
        if self.conn is not None:
            return
        self.conn = await aiosqlite.connect(self.db_path)
        await self.conn.execute("PRAGMA foreign_keys = ON")
        await self.conn.execute("PRAGMA journal_mode = WAL")
        await self._create_tables()

    async def close(self) -> None:
        if self.conn is not None:
            await self.conn.close()
            self.conn = None

    async def _create_tables(self) -> None:
        assert self.conn is not None
        await self.conn.execute("""
            CREATE TABLE IF NOT EXISTS missions (
                mission_id TEXT PRIMARY KEY,
                project_id TEXT NOT NULL,
                scan_id TEXT NOT NULL,
                status TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                mission_json TEXT NOT NULL
            )
        """)
        await self.conn.execute("""
            CREATE TABLE IF NOT EXISTS mission_tasks (
                mission_id TEXT NOT NULL,
                task_id TEXT NOT NULL,
                idempotency_key TEXT NOT NULL,
                state TEXT NOT NULL,
                priority INTEGER NOT NULL,
                fencing_token TEXT,
                task_json TEXT NOT NULL,
                PRIMARY KEY (mission_id, task_id),
                UNIQUE (mission_id, idempotency_key),
                FOREIGN KEY (mission_id) REFERENCES missions(mission_id) ON DELETE CASCADE
            )
        """)
        await self.conn.execute("""
            CREATE TABLE IF NOT EXISTS mission_checkpoints (
                mission_id TEXT NOT NULL,
                checkpoint_seq INTEGER NOT NULL,
                reason TEXT NOT NULL,
                created_at TEXT NOT NULL,
                snapshot_json TEXT NOT NULL,
                PRIMARY KEY (mission_id, checkpoint_seq),
                FOREIGN KEY (mission_id) REFERENCES missions(mission_id) ON DELETE CASCADE
            )
        """)
        await self.conn.execute("""
            CREATE TABLE IF NOT EXISTS mission_events (
                event_id INTEGER PRIMARY KEY AUTOINCREMENT,
                mission_id TEXT NOT NULL,
                event_type TEXT NOT NULL,
                timestamp TEXT NOT NULL,
                task_id TEXT,
                actor TEXT NOT NULL,
                summary TEXT NOT NULL,
                details_json TEXT NOT NULL,
                FOREIGN KEY (mission_id) REFERENCES missions(mission_id) ON DELETE CASCADE
            )
        """)
        await self.conn.commit()

    async def save_mission(self, mission: MissionRecord) -> None:
        if self.conn is None:
            await self.connect()
        assert self.conn is not None
        async with self._lock:
            await self.conn.execute(
                """
                INSERT INTO missions (mission_id, project_id, scan_id, status, updated_at, mission_json)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(mission_id) DO UPDATE SET
                    status = excluded.status,
                    updated_at = excluded.updated_at,
                    mission_json = excluded.mission_json
                """,
                (
                    mission.mission_id,
                    mission.project_id,
                    mission.scan_id,
                    mission.status.value,
                    mission.updated_at,
                    json.dumps(mission.to_dict(), ensure_ascii=False),
                ),
            )
            await self.conn.commit()

    async def load_mission(self, mission_id: str) -> Optional[MissionRecord]:
        if self.conn is None:
            await self.connect()
        assert self.conn is not None
        async with self.conn.execute(
            "SELECT mission_json FROM missions WHERE mission_id = ?", (mission_id,)
        ) as cur:
            row = await cur.fetchone()
        return MissionRecord.from_dict(json.loads(row[0])) if row else None

    async def save_task(self, task: MissionTask) -> None:
        if self.conn is None:
            await self.connect()
        assert self.conn is not None
        async with self._lock:
            await self.conn.execute(
                """
                INSERT INTO mission_tasks (
                    mission_id, task_id, idempotency_key, state, priority, fencing_token, task_json
                )
                VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(mission_id, task_id) DO UPDATE SET
                    state = excluded.state,
                    priority = excluded.priority,
                    fencing_token = excluded.fencing_token,
                    task_json = excluded.task_json
                """,
                (
                    task.mission_id,
                    task.task_id,
                    task.idempotency_key,
                    task.state.value,
                    task.priority,
                    task.fencing_token,
                    json.dumps(task.to_dict(), ensure_ascii=False),
                ),
            )
            await self.conn.commit()

    async def load_tasks(self, mission_id: str) -> Dict[str, MissionTask]:
        if self.conn is None:
            await self.connect()
        assert self.conn is not None
        out: Dict[str, MissionTask] = {}
        async with self.conn.execute(
            "SELECT task_json FROM mission_tasks WHERE mission_id = ?", (mission_id,)
        ) as cur:
            async for (raw,) in cur:
                task = MissionTask.from_dict(json.loads(raw))
                out[task.task_id] = task
        return out

    async def claim_task_cas(
        self,
        mission_id: str,
        task_id: str,
        worker_id: str,
        *,
        lease_ttl_seconds: float = 60.0,
    ) -> Tuple[MissionTask, str]:
        """Atomic SQLite CAS lease preventing concurrent double-execution."""
        if self.conn is None:
            await self.connect()
        assert self.conn is not None
        now = _utc_now()
        token = secrets.token_hex(16)
        expires = _utc_iso(now + timedelta(seconds=max(1.0, float(lease_ttl_seconds))))
        async with self._lock:
            async with self.conn.execute(
                "SELECT state, task_json FROM mission_tasks WHERE mission_id = ? AND task_id = ?",
                (mission_id, task_id),
            ) as cur:
                row = await cur.fetchone()
            if row is None:
                raise KeyError(f"task not found: {task_id!r}")
            state_val, raw = row
            if state_val != TaskState.READY.value:
                raise StaleFencingTokenError(
                    f"task {task_id!r} cannot be leased from state {state_val}"
                )
            task = MissionTask.from_dict(json.loads(raw))
            leased = replace(
                task,
                state=TaskState.LEASED,
                lease_owner=worker_id,
                fencing_token=token,
                lease_expires_at=expires,
                attempt_count=task.attempt_count + 1,
                updated_at=_utc_iso(now),
            )
            cur = await self.conn.execute(
                """
                UPDATE mission_tasks
                SET state = ?, fencing_token = ?, task_json = ?
                WHERE mission_id = ? AND task_id = ? AND state = ?
                """,
                (
                    leased.state.value,
                    token,
                    json.dumps(leased.to_dict(), ensure_ascii=False),
                    mission_id,
                    task_id,
                    TaskState.READY.value,
                ),
            )
            if cur.rowcount != 1:
                await self.conn.rollback()
                raise StaleFencingTokenError(f"CAS lease conflict on task {task_id!r}")
            await self.conn.commit()
            return leased, token

    async def update_task_fenced(
        self,
        mission_id: str,
        task_id: str,
        fencing_token: str,
        **updates: Any,
    ) -> MissionTask:
        """Mutate a leased/running task only if fencing_token still matches."""
        if self.conn is None:
            await self.connect()
        assert self.conn is not None
        async with self._lock:
            async with self.conn.execute(
                "SELECT fencing_token, task_json FROM mission_tasks WHERE mission_id = ? AND task_id = ?",
                (mission_id, task_id),
            ) as cur:
                row = await cur.fetchone()
            if row is None:
                raise KeyError(f"task not found: {task_id!r}")
            current_token, raw = row
            if not current_token or current_token != fencing_token:
                raise StaleFencingTokenError(
                    f"stale fencing token for task {task_id!r}"
                )
            task = MissionTask.from_dict(json.loads(raw))
            updates["updated_at"] = _utc_iso()
            updated = replace(task, **updates)
            new_token = None if updated.state in _TERMINAL_TASK_STATES | {TaskState.READY, TaskState.WAITING_APPROVAL} else fencing_token
            if new_token is None:
                updated = replace(updated, fencing_token=None, lease_owner=None, lease_expires_at=None)
            cur = await self.conn.execute(
                """
                UPDATE mission_tasks
                SET state = ?, fencing_token = ?, task_json = ?
                WHERE mission_id = ? AND task_id = ? AND fencing_token = ?
                """,
                (
                    updated.state.value,
                    new_token,
                    json.dumps(updated.to_dict(), ensure_ascii=False),
                    mission_id,
                    task_id,
                    fencing_token,
                ),
            )
            if cur.rowcount != 1:
                await self.conn.rollback()
                raise StaleFencingTokenError(f"fenced update conflict on task {task_id!r}")
            await self.conn.commit()
            return updated

    async def save_checkpoint(self, mission: MissionRecord, reason: str, tasks: Dict[str, MissionTask]) -> int:
        if self.conn is None:
            await self.connect()
        assert self.conn is not None
        seq = mission.checkpoint_seq + 1
        snap = {
            "mission_status": mission.status.value,
            "active_cycle": mission.active_cycle,
            "task_counts": _count_task_states(tasks.values()),
            "reason": sanitize_utf8_text(reason, max_length=256),
        }
        async with self._lock:
            await self.conn.execute(
                """
                INSERT INTO mission_checkpoints (mission_id, checkpoint_seq, reason, created_at, snapshot_json)
                VALUES (?, ?, ?, ?, ?)
                """,
                (mission.mission_id, seq, snap["reason"], _utc_iso(), json.dumps(snap, ensure_ascii=False)),
            )
            await self.conn.commit()
        return seq

    async def append_event(
        self,
        mission_id: str,
        event_type: str,
        summary: str,
        *,
        task_id: Optional[str] = None,
        actor: str = "MissionController",
        details: Optional[Dict[str, Any]] = None,
    ) -> MissionEvent:
        if self.conn is None:
            await self.connect()
        assert self.conn is not None
        ts = _utc_iso()
        clean_summary = sanitize_utf8_text(summary, max_length=512)
        clean_details = dict(details or {})
        async with self._lock:
            cur = await self.conn.execute(
                """
                INSERT INTO mission_events (mission_id, event_type, timestamp, task_id, actor, summary, details_json)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (mission_id, event_type, ts, task_id, actor, clean_summary, json.dumps(clean_details, ensure_ascii=False)),
            )
            await self.conn.commit()
            event_id = int(cur.lastrowid or 0)
        return MissionEvent(event_id, mission_id, event_type, ts, task_id, actor, clean_summary, clean_details)

    async def list_events(self, mission_id: str) -> List[MissionEvent]:
        if self.conn is None:
            await self.connect()
        assert self.conn is not None
        events: List[MissionEvent] = []
        async with self.conn.execute(
            """
            SELECT event_id, mission_id, event_type, timestamp, task_id, actor, summary, details_json
            FROM mission_events WHERE mission_id = ? ORDER BY event_id ASC
            """,
            (mission_id,),
        ) as cur:
            async for row in cur:
                events.append(MissionEvent(
                    event_id=int(row[0]),
                    mission_id=str(row[1]),
                    event_type=str(row[2]),
                    timestamp=str(row[3]),
                    task_id=row[4],
                    actor=str(row[5]),
                    summary=str(row[6]),
                    details=json.loads(row[7] or "{}"),
                ))
        return events


def _count_task_states(tasks: Iterable[MissionTask]) -> Dict[str, int]:
    counts: Dict[str, int] = {}
    for t in tasks:
        counts[t.state.value] = counts.get(t.state.value, 0) + 1
    return dict(sorted(counts.items()))


class MissionScheduler:
    """Coverage-aware deterministic scheduler validating DAG dependencies & priorities."""

    def __init__(
        self,
        *,
        inventory: AssetInventory,
        ledger: ExplorationLedger,
        tool_registry: ToolRegistry,
    ) -> None:
        self.inventory = inventory
        self.ledger = ledger
        self.tool_registry = tool_registry

    def _evidence_ids_present(self) -> Set[str]:
        present: Set[str] = set()
        summary = self.ledger.summary()
        for art in summary.get("evidence") or []:
            eid = art.get("evidence_id")
            if eid:
                present.add(str(eid))
        for node in self.ledger.nodes():
            present.add(node.node_id)
        return present

    def evaluate_transitions(
        self,
        tasks: Dict[str, MissionTask],
    ) -> Tuple[List[MissionTask], List[str]]:
        """Promote eligible PENDING tasks to READY, or BLOCK impossible tasks."""
        updates: List[MissionTask] = []
        notes: List[str] = []
        evidence_ids = self._evidence_ids_present()

        for task in tasks.values():
            if task.state != TaskState.PENDING:
                continue
            spec = self.tool_registry.get(task.capability)
            if spec is None or spec.approval_level == ApprovalLevel.FORBIDDEN:
                updates.append(replace(
                    task, state=TaskState.BLOCKED,
                    last_error=f"capability {task.capability!r} unregistered or FORBIDDEN",
                    updated_at=_utc_iso(),
                ))
                notes.append(f"blocked {task.task_id}: forbidden/unregistered capability")
                continue

            # All referenced assets must be AUTHORIZED.
            unauthorized = [
                aid for aid in task.asset_ids
                if (a := self.inventory.get(aid)) is None or a.scope_status != AssetScopeStatus.AUTHORIZED
            ]
            if task.asset_ids and unauthorized:
                updates.append(replace(
                    task, state=TaskState.BLOCKED,
                    last_error=f"unauthorized/missing asset(s): {unauthorized}",
                    updated_at=_utc_iso(),
                ))
                notes.append(f"blocked {task.task_id}: unauthorized assets")
                continue

            # Check DAG prerequisites.
            dep_states = [tasks[d].state if d in tasks else TaskState.FAILED for d in task.depends_on]
            if any(st in (TaskState.FAILED, TaskState.CANCELLED, TaskState.BLOCKED) for st in dep_states):
                updates.append(replace(
                    task, state=TaskState.BLOCKED,
                    last_error="dependency task failed, cancelled, or blocked",
                    updated_at=_utc_iso(),
                ))
                notes.append(f"blocked {task.task_id}: failed dependency")
                continue
            if any(st != TaskState.COMPLETED for st in dep_states):
                continue

            # Check evidence prerequisites.
            if any(eid not in evidence_ids for eid in task.evidence_prerequisites):
                continue

            updates.append(replace(task, state=TaskState.READY, updated_at=_utc_iso()))
        return updates, notes

    def rank_ready_tasks(
        self,
        tasks: Dict[str, MissionTask],
        *,
        remaining_requests: int,
        covered_assets: Optional[Set[str]] = None,
        ai_priority_hints: Optional[Dict[str, int]] = None,
    ) -> Tuple[List[MissionTask], List[str]]:
        """Return deterministically ordered READY tasks within remaining request budget."""
        covered = covered_assets or set()
        rejected_hints: List[str] = []
        valid_hints: Dict[str, int] = {}
        for tid, bonus in (ai_priority_hints or {}).items():
            if tid not in tasks or tasks[tid].state != TaskState.READY:
                rejected_hints.append(f"rejected AI priority hint for non-ready/unknown task {tid!r}")
                continue
            valid_hints[tid] = max(-20, min(20, int(bonus)))

        scored: List[Tuple[float, MissionTask]] = []
        for task in tasks.values():
            if task.state != TaskState.READY:
                continue
            if task.estimated_requests > remaining_requests:
                continue
            unexplored_bonus = 15.0 if any(aid not in covered for aid in task.asset_ids) else 0.0
            param_bonus = 5.0 if task.parameter else 0.0
            failure_penalty = task.attempt_count * 10.0
            hint_adj = float(valid_hints.get(task.task_id, 0))
            cost_factor = max(1.0, float(task.estimated_requests))
            score = (
                float(task.priority)
                + (task.expected_info_gain * 30.0)
                + unexplored_bonus
                + param_bonus
                + hint_adj
                - failure_penalty
                - (cost_factor * 0.5)
            )
            scored.append((score, task))

        scored.sort(key=lambda item: (-item[0], item[1].created_at, item[1].task_id))
        return [t for _, t in scored], rejected_hints


class MissionController:
    """Durable autonomous mission orchestrator wrapping existing AI Look security gates."""

    def __init__(
        self,
        *,
        mission: MissionRecord,
        store: MissionStore,
        session: AssessmentSession,
        tool_registry: ToolRegistry,
        scope_engine: Any,
        budget_manager: BudgetManager,
        ledger_store: Optional[AssessmentLedgerStore] = None,
        max_concurrency: int = 3,
        task_timeout_seconds: float = 30.0,
        lease_ttl_seconds: float = 60.0,
    ) -> None:
        self.mission = mission
        self.store = store
        self.session = session
        self.tool_registry = tool_registry
        self.scope_engine = scope_engine
        self.budget_manager = budget_manager
        self.ledger_store = ledger_store
        self.max_concurrency = max(1, int(max_concurrency))
        self.task_timeout_seconds = max(0.1, float(task_timeout_seconds))
        self.lease_ttl_seconds = max(1.0, float(lease_ttl_seconds))
        self.scheduler = MissionScheduler(
            inventory=session.assets,
            ledger=session.ledger,
            tool_registry=tool_registry,
        )
        self._tasks: Dict[str, MissionTask] = {}
        self._idempotency_index: Dict[str, str] = {}
        self._lock = asyncio.Lock()

    @classmethod
    async def create(
        cls,
        *,
        mission_id: str,
        objective: str,
        store: MissionStore,
        session: AssessmentSession,
        tool_registry: ToolRegistry,
        scope_engine: Any,
        budget_manager: BudgetManager,
        ledger_store: Optional[AssessmentLedgerStore] = None,
        authorization_reference: str = "",
        max_request_budget: int = 100,
        max_token_budget: int = 0,
        max_cost_usd: float = 0.0,
        time_budget_seconds: float = 600.0,
        max_concurrency: int = 3,
        task_timeout_seconds: float = 30.0,
        lease_ttl_seconds: float = 60.0,
    ) -> "MissionController":
        await store.connect()
        now = _utc_now()
        authorized = False
        try:
            authorized = bool(scope_engine and scope_engine.is_authorized(session.target_url, "GET"))
        except Exception:
            authorized = False
        initial_status = MissionStatus.READY if authorized else MissionStatus.AUTHORIZATION_REQUIRED
        deadline = _utc_iso(now + timedelta(seconds=max(1.0, float(time_budget_seconds))))
        mission = MissionRecord(
            mission_id=mission_id,
            project_id=session.project_id,
            scan_id=session.scan_id,
            target_url=session.target_url,
            authorization_reference=authorization_reference or str(getattr(scope_engine, "authorization_reference", "") or ""),
            scope_policy_digest=compute_scope_policy_digest(scope_engine),
            objective=sanitize_utf8_text(objective, max_length=512),
            status=initial_status,
            created_at=_utc_iso(now),
            updated_at=_utc_iso(now),
            max_request_budget=int(max_request_budget),
            max_token_budget=int(max_token_budget),
            max_cost_usd=float(max_cost_usd),
            time_budget_seconds=float(time_budget_seconds),
            deadline_utc=deadline,
        )
        await store.save_mission(mission)
        await store.append_event(
            mission_id, "MISSION_CREATED",
            f"Mission created with status={initial_status.value}",
            details={"scope_policy_digest": mission.scope_policy_digest, "target_url": mission.target_url},
        )
        if ledger_store is not None:
            await ledger_store.save_session(session)
        return cls(
            mission=mission, store=store, session=session,
            tool_registry=tool_registry, scope_engine=scope_engine,
            budget_manager=budget_manager, ledger_store=ledger_store,
            max_concurrency=max_concurrency,
            task_timeout_seconds=task_timeout_seconds,
            lease_ttl_seconds=lease_ttl_seconds,
        )

    @classmethod
    async def load_and_recover(
        cls,
        *,
        mission_id: str,
        store: MissionStore,
        session: AssessmentSession,
        tool_registry: ToolRegistry,
        scope_engine: Any,
        budget_manager: BudgetManager,
        ledger_store: Optional[AssessmentLedgerStore] = None,
        max_concurrency: int = 3,
        task_timeout_seconds: float = 30.0,
        lease_ttl_seconds: float = 60.0,
    ) -> Tuple["MissionController", int]:
        """Reload a persisted mission, verify scope digest, and reclaim interrupted leases."""
        await store.connect()
        mission = await store.load_mission(mission_id)
        if mission is None:
            raise KeyError(f"mission not found: {mission_id!r}")
        live_digest = compute_scope_policy_digest(scope_engine)
        if live_digest != mission.scope_policy_digest:
            raise ScopePolicyDriftError(
                f"scope policy digest changed ({mission.scope_policy_digest[:12]} -> {live_digest[:12]})"
            )
        ctrl = cls(
            mission=mission, store=store, session=session,
            tool_registry=tool_registry, scope_engine=scope_engine,
            budget_manager=budget_manager, ledger_store=ledger_store,
            max_concurrency=max_concurrency,
            task_timeout_seconds=task_timeout_seconds,
            lease_ttl_seconds=lease_ttl_seconds,
        )
        ctrl._tasks = await store.load_tasks(mission_id)
        ctrl._idempotency_index = {t.idempotency_key: t.task_id for t in ctrl._tasks.values()}
        recovered = await ctrl.recover_interrupted_tasks()
        return ctrl, recovered

    def tasks(self) -> List[MissionTask]:
        return list(self._tasks.values())

    def get_task(self, task_id: str) -> Optional[MissionTask]:
        return self._tasks.get(task_id)

    async def transition(self, target: MissionStatus, reason: str = "") -> MissionRecord:
        _validate_transition(self.mission.status, target)
        self.mission = replace(
            self.mission,
            status=target,
            updated_at=_utc_iso(),
            last_checkpoint_reason=sanitize_utf8_text(reason, max_length=256),
        )
        await self.store.save_mission(self.mission)
        await self.store.append_event(
            self.mission.mission_id, "MISSION_TRANSITION",
            f"status -> {target.value}" + (f": {reason}" if reason else ""),
        )
        return self.mission

    async def _checkpoint(self, reason: str) -> None:
        seq = await self.store.save_checkpoint(self.mission, reason, self._tasks)
        self.mission = replace(
            self.mission,
            checkpoint_seq=seq,
            updated_at=_utc_iso(),
            last_checkpoint_reason=sanitize_utf8_text(reason, max_length=256),
            coverage_summary={"task_states": _count_task_states(self._tasks.values())},
        )
        await self.store.save_mission(self.mission)
        if self.ledger_store is not None:
            await self.ledger_store.save_session(self.session)

    async def add_task(
        self,
        *,
        title: str,
        capability: str,
        worker_role: str = "",
        asset_ids: Sequence[str] = (),
        parameter: str = "",
        method: str = "GET",
        auth_role: str = "anonymous",
        tool_input: Optional[Dict[str, Any]] = None,
        depends_on: Sequence[str] = (),
        evidence_prerequisites: Sequence[str] = (),
        priority: int = 50,
        estimated_requests: Optional[int] = None,
        expected_info_gain: float = 0.5,
        max_retries: int = 1,
        rationale: str = "",
        reopen_reason: str = "",
        task_id: Optional[str] = None,
    ) -> Tuple[MissionTask, bool]:
        """Add a task to the DAG; returns (task, created).

        Deduplicates by canonical idempotency_key. Completed tasks are never
        re-queued unless ``reopen_reason`` is explicitly supplied.
        """
        async with self._lock:
            spec = self.tool_registry.get(capability)
            approval_level = spec.approval_level if spec is not None else ApprovalLevel.AUTO
            est_reqs = int(estimated_requests if estimated_requests is not None else (spec.estimated_requests if spec else 1))
            resolved_role = worker_role or (spec.allowed_worker_roles[0] if spec and spec.allowed_worker_roles else "RECON_DISCOVERY_WORKER")
            idem = compute_task_idempotency_key(
                self.mission.mission_id, capability, asset_ids, parameter, method, auth_role,
            )
            if idem in self._idempotency_index:
                existing = self._tasks[self._idempotency_index[idem]]
                if existing.state == TaskState.COMPLETED and reopen_reason:
                    reopened = replace(
                        existing,
                        state=TaskState.PENDING,
                        reopen_reason=sanitize_utf8_text(reopen_reason, max_length=256),
                        updated_at=_utc_iso(),
                    )
                    self._tasks[existing.task_id] = reopened
                    await self.store.save_task(reopened)
                    await self.store.append_event(
                        self.mission.mission_id, "TASK_REOPENED",
                        f"Reopened completed task {existing.task_id}: {reopen_reason}",
                        task_id=existing.task_id,
                    )
                    return reopened, True
                return existing, False

            tid = task_id or f"task-{secrets.token_hex(6)}"
            clean_deps = tuple(dict.fromkeys(str(d) for d in depends_on if d))
            if _detect_cycle(self._tasks, tid, clean_deps):
                raise TaskDependencyCycleError(f"task {tid!r} introduces a dependency cycle")

            now = _utc_iso()
            task = MissionTask(
                task_id=tid,
                mission_id=self.mission.mission_id,
                idempotency_key=idem,
                title=sanitize_utf8_text(title, max_length=256),
                rationale=sanitize_utf8_text(rationale, max_length=512),
                capability=capability,
                worker_role=resolved_role,
                asset_ids=tuple(str(a) for a in asset_ids),
                parameter=parameter,
                method=method.upper(),
                auth_role=auth_role,
                tool_input=dict(tool_input or {}),
                depends_on=clean_deps,
                evidence_prerequisites=tuple(str(e) for e in evidence_prerequisites),
                priority=max(1, min(100, int(priority))),
                estimated_requests=max(0, est_reqs),
                expected_info_gain=max(0.0, min(1.0, float(expected_info_gain))),
                approval_level=approval_level,
                max_retries=max(0, int(max_retries)),
                state=TaskState.PENDING,
                created_at=now,
                updated_at=now,
            )
            self._tasks[tid] = task
            self._idempotency_index[idem] = tid
            await self.store.save_task(task)
            await self.store.append_event(
                self.mission.mission_id, "TASK_ADDED",
                f"Added {capability} task ({tid})",
                task_id=tid,
                details={"depends_on": list(clean_deps), "priority": task.priority},
            )
            return task, True

    async def recover_interrupted_tasks(self) -> int:
        """Reclaim LEASED/RUNNING tasks after process crash/interruption."""
        recovered = 0
        for tid, task in list(self._tasks.items()):
            if task.state in (TaskState.LEASED, TaskState.RUNNING):
                new_state = TaskState.READY if task.attempt_count <= task.max_retries else TaskState.FAILED
                err = (
                    "recovered interrupted lease for retry"
                    if new_state == TaskState.READY
                    else "interrupted lease exceeded max_retries"
                )
                updated = replace(
                    task,
                    state=new_state,
                    lease_owner=None,
                    fencing_token=None,
                    lease_expires_at=None,
                    last_error=err,
                    updated_at=_utc_iso(),
                )
                self._tasks[tid] = updated
                await self.store.save_task(updated)
                await self.store.append_event(
                    self.mission.mission_id, "TASK_RECOVERED",
                    f"Recovered {tid}: {task.state.value} -> {new_state.value}",
                    task_id=tid,
                )
                recovered += 1
        if recovered or self.mission.status == MissionStatus.RUNNING:
            if self.mission.status == MissionStatus.RUNNING:
                self.mission = replace(self.mission, status=MissionStatus.INTERRUPTED, recovery_count=self.mission.recovery_count + 1, updated_at=_utc_iso())
            else:
                self.mission = replace(self.mission, recovery_count=self.mission.recovery_count + 1, updated_at=_utc_iso())
            await self._checkpoint(f"recovered {recovered} interrupted task(s)")
        return recovered

    def _remaining_requests(self) -> int:
        try:
            origin_rem = self.budget_manager.limit(self.mission.scan_id, self.mission.target_url) - self.budget_manager.used(self.mission.scan_id, self.mission.target_url)
            mission_used = self.budget_manager.used(self.mission.scan_id, self.mission.target_url)
            mission_rem = self.mission.max_request_budget - mission_used
            return max(0, min(origin_rem, mission_rem))
        except InvalidBudgetOriginError:
            return 0

    def _time_expired(self) -> bool:
        dl = _parse_utc(self.mission.deadline_utc)
        return dl is not None and _utc_now() >= dl

    async def record_ai_usage(self, tokens: int, cost_usd: float) -> None:
        self.mission = replace(
            self.mission,
            tokens_used=self.mission.tokens_used + max(0, int(tokens)),
            cost_usd_used=round(self.mission.cost_usd_used + max(0.0, float(cost_usd)), 8),
            updated_at=_utc_iso(),
        )
        await self.store.save_mission(self.mission)

    async def _execute_one(
        self,
        task_id: str,
        cancel_event: Optional[asyncio.Event] = None,
    ) -> MissionTask:
        worker_id = f"{self._tasks[task_id].worker_role}:{task_id[:8]}"
        try:
            leased, token = await self.store.claim_task_cas(
                self.mission.mission_id, task_id, worker_id,
                lease_ttl_seconds=self.lease_ttl_seconds,
            )
        except StaleFencingTokenError:
            return self._tasks[task_id]
        self._tasks[task_id] = leased

        if cancel_event is not None and cancel_event.is_set():
            cancelled = await self.store.update_task_fenced(
                self.mission.mission_id, task_id, token,
                state=TaskState.CANCELLED, last_error="cancelled before start",
            )
            self._tasks[task_id] = cancelled
            await self.store.append_event(self.mission.mission_id, "TASK_CANCELLED", f"Cancelled {task_id}", task_id=task_id)
            return cancelled

        # Approval check before execution.
        spec = self.tool_registry.get(leased.capability)
        if spec is not None and spec.approval_level == ApprovalLevel.OPERATOR_REQUIRED:
            decision, reason = self.tool_registry.approval_gate.check(
                spec.approval_level,
                ApprovalRequest(
                    scan_id=self.mission.scan_id,
                    tool_id=leased.capability,
                    worker_role=leased.worker_role,
                    asset_ids=leased.asset_ids,
                    rationale=leased.rationale,
                    estimated_requests=leased.estimated_requests,
                ),
            )
            if decision != ApprovalDecision.APPROVED:
                waiting = await self.store.update_task_fenced(
                    self.mission.mission_id, task_id, token,
                    state=TaskState.WAITING_APPROVAL, last_error=reason,
                )
                self._tasks[task_id] = waiting
                await self.store.append_event(
                    self.mission.mission_id, "TASK_WAITING_APPROVAL",
                    f"{leased.capability} awaiting operator approval", task_id=task_id,
                )
                return waiting

        running = await self.store.update_task_fenced(
            self.mission.mission_id, task_id, token, state=TaskState.RUNNING,
        )
        self._tasks[task_id] = running
        ctx = ToolExecutionContext(
            scan_id=self.mission.scan_id,
            worker_role=running.worker_role,
            scope_engine=self.scope_engine,
            budget_manager=self.budget_manager,
            asset_ids=running.asset_ids,
            rationale=running.rationale,
            metadata={"mission_id": self.mission.mission_id, "task_id": task_id},
        )
        try:
            res: ToolExecutionResult = await asyncio.wait_for(
                self.tool_registry.invoke(running.capability, dict(running.tool_input), ctx),
                timeout=self.task_timeout_seconds,
            )
        except asyncio.TimeoutError:
            retry_state = TaskState.READY if running.attempt_count <= running.max_retries else TaskState.FAILED
            updated = await self.store.update_task_fenced(
                self.mission.mission_id, task_id, token,
                state=retry_state, last_error="worker execution timed out",
            )
            self._tasks[task_id] = updated
            await self.store.append_event(
                self.mission.mission_id, "TASK_TIMEOUT",
                f"Task {task_id} timed out -> {retry_state.value}", task_id=task_id,
            )
            return updated
        except asyncio.CancelledError:
            cancelled = await self.store.update_task_fenced(
                self.mission.mission_id, task_id, token,
                state=TaskState.CANCELLED, last_error="worker task cancelled",
            )
            self._tasks[task_id] = cancelled
            raise
        except Exception as exc:
            retry_state = TaskState.READY if running.attempt_count <= running.max_retries else TaskState.FAILED
            updated = await self.store.update_task_fenced(
                self.mission.mission_id, task_id, token,
                state=retry_state, last_error=f"{type(exc).__name__}: {str(exc)[:180]}",
            )
            self._tasks[task_id] = updated
            await self.store.append_event(
                self.mission.mission_id, "TASK_ERROR",
                f"Task {task_id} failed: {type(exc).__name__} -> {retry_state.value}", task_id=task_id,
            )
            return updated

        if res.status == "OK":
            updated = await self.store.update_task_fenced(
                self.mission.mission_id, task_id, token,
                state=TaskState.COMPLETED,
                requests_spent=res.requests_spent,
                completion_result={
                    "status": res.status,
                    "coverage_outcome": res.coverage_outcome.value,
                    "summary": sanitize_utf8_text(res.summary, max_length=512),
                },
                last_error="",
            )
            evt = "TASK_COMPLETED"
        elif res.status == "DEFERRED":
            updated = await self.store.update_task_fenced(
                self.mission.mission_id, task_id, token,
                state=TaskState.WAITING_APPROVAL,
                requests_spent=res.requests_spent,
                last_error=sanitize_utf8_text(res.summary, max_length=256),
            )
            evt = "TASK_WAITING_APPROVAL"
        elif res.status in ("DENIED", "SKIPPED"):
            updated = await self.store.update_task_fenced(
                self.mission.mission_id, task_id, token,
                state=TaskState.BLOCKED,
                requests_spent=res.requests_spent,
                last_error=sanitize_utf8_text(res.summary, max_length=256),
            )
            evt = "TASK_BLOCKED"
        else:
            updated = await self.store.update_task_fenced(
                self.mission.mission_id, task_id, token,
                state=TaskState.FAILED,
                requests_spent=res.requests_spent,
                last_error=sanitize_utf8_text(res.summary, max_length=256),
            )
            evt = "TASK_FAILED"
        self._tasks[task_id] = updated
        await self.store.append_event(
            self.mission.mission_id, evt,
            f"{running.capability} -> {updated.state.value}: {res.summary[:160]}",
            task_id=task_id,
            details={"requests_spent": res.requests_spent, "coverage_outcome": res.coverage_outcome.value},
        )
        return updated

    async def run(
        self,
        *,
        max_cycles: int = 8,
        cancel_event: Optional[asyncio.Event] = None,
        ai_priority_hints: Optional[Dict[str, int]] = None,
    ) -> MissionRunSummary:
        """Execute scheduled DAG tasks up to completion, approval pause, or budget/time limit."""
        if self.mission.status == MissionStatus.AUTHORIZATION_REQUIRED:
            await self._checkpoint("authorization required")
            return await self._build_summary(0)
        if self.mission.status in (MissionStatus.INTERRUPTED, MissionStatus.PAUSED, MissionStatus.WAITING_APPROVAL):
            # Re-queue WAITING_APPROVAL tasks so newly granted approvals are checked.
            for tid, task in list(self._tasks.items()):
                if task.state == TaskState.WAITING_APPROVAL:
                    req_spec = self.tool_registry.get(task.capability)
                    if req_spec is not None:
                        dec, _ = self.tool_registry.approval_gate.check(
                            req_spec.approval_level,
                            ApprovalRequest(
                                scan_id=self.mission.scan_id, tool_id=task.capability,
                                worker_role=task.worker_role, asset_ids=task.asset_ids,
                                rationale=task.rationale, estimated_requests=task.estimated_requests,
                            ),
                        )
                        if dec == ApprovalDecision.APPROVED:
                            ready_t = replace(task, state=TaskState.READY, last_error="", updated_at=_utc_iso())
                            self._tasks[tid] = ready_t
                            await self.store.save_task(ready_t)
            await self.transition(MissionStatus.READY, "preparing resume")

        if self.mission.status == MissionStatus.READY:
            await self.transition(MissionStatus.RUNNING, "mission execution started")

        sem = asyncio.Semaphore(self.max_concurrency)
        for _ in range(max(1, int(max_cycles))):
            if cancel_event is not None and cancel_event.is_set():
                await self.transition(MissionStatus.CANCELLED, "cancelled by operator")
                await self._checkpoint("cancelled")
                break
            if self._time_expired():
                await self.transition(MissionStatus.BLOCKED, "mission time budget exhausted")
                await self._checkpoint("time budget exhausted")
                break
            if self.mission.max_token_budget and self.mission.tokens_used >= self.mission.max_token_budget:
                await self.transition(MissionStatus.BLOCKED, "mission token budget exhausted")
                await self._checkpoint("token budget exhausted")
                break
            if self.mission.max_cost_usd and self.mission.cost_usd_used >= self.mission.max_cost_usd:
                await self.transition(MissionStatus.BLOCKED, "mission cost budget exhausted")
                await self._checkpoint("cost budget exhausted")
                break

            self.mission = replace(self.mission, active_cycle=self.mission.active_cycle + 1, updated_at=_utc_iso())
            await self.store.save_mission(self.mission)

            # Evaluate DAG dependencies -> READY/BLOCKED.
            changed, notes = self.scheduler.evaluate_transitions(self._tasks)
            for t in changed:
                self._tasks[t.task_id] = t
                await self.store.save_task(t)
            for note in notes:
                await self.store.append_event(self.mission.mission_id, "SCHEDULER_NOTE", note)

            remaining = self._remaining_requests()
            ready_batch, rejected_hints = self.scheduler.rank_ready_tasks(
                self._tasks, remaining_requests=remaining, ai_priority_hints=ai_priority_hints,
            )
            for msg in rejected_hints:
                await self.store.append_event(self.mission.mission_id, "AI_HINT_REJECTED", msg)

            if not ready_batch:
                states = {t.state for t in self._tasks.values()}
                if TaskState.WAITING_APPROVAL in states:
                    await self.transition(MissionStatus.WAITING_APPROVAL, "awaiting operator approval")
                elif TaskState.READY in states:
                    await self.transition(MissionStatus.BLOCKED, "request budget exhausted before remaining tasks")
                elif any(st in states for st in (TaskState.PENDING, TaskState.BLOCKED)):
                    await self.transition(MissionStatus.BLOCKED, "unresolved or blocked tasks remain")
                elif TaskState.FAILED in states and TaskState.COMPLETED not in states:
                    await self.transition(MissionStatus.FAILED, "all tasks failed")
                else:
                    await self.transition(MissionStatus.COMPLETED, "all eligible tasks completed")
                await self._checkpoint(f"cycle {self.mission.active_cycle} settled")
                break

            async def _bounded(tid: str) -> MissionTask:
                async with sem:
                    return await self._execute_one(tid, cancel_event=cancel_event)

            await asyncio.gather(*[_bounded(t.task_id) for t in ready_batch])
            await self._checkpoint(f"cycle {self.mission.active_cycle} completed")

        return await self._build_summary(0)

    async def _build_summary(self, recovered: int) -> MissionRunSummary:
        counts = _count_task_states(self._tasks.values())
        events = await self.store.list_events(self.mission.mission_id)
        try:
            used = self.budget_manager.used(self.mission.scan_id, self.mission.target_url)
        except InvalidBudgetOriginError:
            used = sum(t.requests_spent for t in self._tasks.values())
        return MissionRunSummary(
            mission=self.mission,
            tasks_total=len(self._tasks),
            tasks_completed=counts.get(TaskState.COMPLETED.value, 0),
            tasks_failed=counts.get(TaskState.FAILED.value, 0),
            tasks_blocked=counts.get(TaskState.BLOCKED.value, 0),
            tasks_waiting_approval=counts.get(TaskState.WAITING_APPROVAL.value, 0),
            tasks_cancelled=counts.get(TaskState.CANCELLED.value, 0),
            requests_used=used,
            recovered_tasks=recovered,
            events_count=len(events),
        )
