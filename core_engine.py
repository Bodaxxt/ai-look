import asyncio
import hashlib
import json
import logging
import uuid
from datetime import datetime, timezone
from enum import Enum
from typing import TYPE_CHECKING, Any, Dict, List, Optional, Set

import aiosqlite
import httpx
from pydantic import BaseModel, Field

from ai_security import (
    build_ai_messages,
    format_ai_interpretation,
    prepare_untrusted_evidence,
    validate_ai_draft,
)

if TYPE_CHECKING:
    from config import Settings

logger = logging.getLogger(__name__)


# ==========================================
# 1. Models & Enums
# ==========================================

class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


class FindingStatus(str, Enum):
    OPEN = "OPEN"
    CONFIRMED = "CONFIRMED"
    FALSE_POSITIVE = "FALSE_POSITIVE"
    FIXED = "FIXED"
    REOPENED = "REOPENED"


class ObservationStatus(str, Enum):
    PRESENT = "PRESENT"
    ABSENT = "ABSENT"
    NOT_TESTED = "NOT_TESTED"


class Finding(BaseModel):
    id: str = Field(default_factory=lambda: str(uuid.uuid4()))

    type: str
    target: str
    parameter: str
    method: Optional[str] = None

    severity: Severity
    confidence: float = Field(ge=0.0, le=1.0)
    cvss_score: Optional[float] = Field(default=None, ge=0.0, le=10.0)

    risk_score: float = 0.0
    priority_score: float = 0.0
    priority_reasons: List[str] = Field(default_factory=list)
    evidence: List[str] = Field(default_factory=list)

    source: str
    status: FindingStatus = FindingStatus.OPEN
    remediation: str = ""

    observation_status: ObservationStatus = ObservationStatus.PRESENT

    cwe_id: Optional[str] = None
    fingerprint: Optional[str] = None
    ai_interpretation: Optional[str] = None

    requires_human_review: bool = False

    first_seen: Optional[str] = None
    last_seen: Optional[str] = None

    # Advisory classical-ML triage (Sprint 4). These fields never replace
    # authoritative status/CWE/CVSS/severity/fingerprint.
    ml_class: Optional[str] = None
    ml_confidence: Optional[float] = Field(default=None, ge=0.0, le=1.0)
    ml_class_suggestions: List[Dict[str, Any]] = Field(default_factory=list)
    ml_cwe_suggestions: List[Dict[str, Any]] = Field(default_factory=list)
    ml_false_positive_risk: Optional[float] = Field(default=None, ge=0.0, le=1.0)
    ml_priority_adjustment: float = 0.0
    ml_model_version: Optional[str] = None
    ml_reasons: List[str] = Field(default_factory=list)
    # Unified advisory enrichment (ML/RAG/lookup/priority provenance).
    # Never authoritative: status/severity/CWE/CVSS stay deterministic.
    enrichment: Dict[str, Any] = Field(default_factory=dict)


# ==========================================
# 2. Date Utilities
# ==========================================

def normalize_scan_date(value: str) -> str:
    """
    Normalize timestamps to UTC with fixed microsecond precision.
    This allows safe lexical comparison in SQLite.
    """
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    parsed = parsed.astimezone(timezone.utc)
    return parsed.isoformat(timespec="microseconds").replace("+00:00", "Z")


# ==========================================
# 3. Deduplication Engine
# ==========================================

class DeduplicationEngine:

    def fingerprint_for(
        self,
        method: Optional[str],
        target: str,
        finding_type: str,
        parameter: str,
    ) -> str:
        """
        Compute the canonical fingerprint from raw identity components.

        This permits coverage registration for executed tests that produced
        no Finding, without fabricating a Finding. The output is identical
        to generate_fingerprint().
        """
        method = (method or "UNKNOWN").upper()
        target = target.rstrip("/") or "/"
        finding_type = finding_type.upper()
        payload = f"{method}|{target}|{finding_type}|{parameter}"
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()

    def generate_fingerprint(self, finding: Finding) -> str:
        return self.fingerprint_for(
            finding.method,
            finding.target,
            finding.type,
            finding.parameter,
        )

    def deduplicate(self, findings: List[Finding]) -> List[Finding]:
        severity_priority = {
            Severity.INFO: 0,
            Severity.LOW: 1,
            Severity.MEDIUM: 2,
            Severity.HIGH: 3,
            Severity.CRITICAL: 4,
        }
        grouped = {}
        for finding in findings:
            fingerprint = self.generate_fingerprint(finding)
            finding.fingerprint = fingerprint
            if fingerprint not in grouped:
                grouped[fingerprint] = finding
            else:
                original = grouped[fingerprint]
                original.evidence = list(
                    dict.fromkeys(original.evidence + finding.evidence)
                )
                sources = [source.strip() for source in original.source.split(",")]
                new_sources = [source.strip() for source in finding.source.split(",")]
                for source in new_sources:
                    if source and source not in sources:
                        sources.append(source)
                original.source = ", ".join(sources)
                if severity_priority[finding.severity] > severity_priority[original.severity]:
                    original.severity = finding.severity
                original.confidence = max(original.confidence, finding.confidence)
                if finding.cvss_score is not None and (
                    original.cvss_score is None
                    or finding.cvss_score > original.cvss_score
                ):
                    original.cvss_score = finding.cvss_score
        return list(grouped.values())


# ==========================================
# 4. Risk Scoring Engine
# ==========================================

class RiskScoringEngine:

    def calculate_priority(self, finding: Finding) -> Finding:
        """
        Compute a transparent, deterministic baseline priority score (0-100)
        with explicit reasons. Never excludes candidates or cancels confirmed findings.
        """
        severity_weights = {
            "CRITICAL": 40.0,
            "HIGH": 30.0,
            "MEDIUM": 20.0,
            "LOW": 10.0,
            "INFO": 2.0,
        }
        status_weights = {
            FindingStatus.CONFIRMED: 15.0,
            FindingStatus.REOPENED: 12.0,
            FindingStatus.OPEN: 5.0,
            FindingStatus.FIXED: 0.0,
            FindingStatus.FALSE_POSITIVE: 0.0,
        }
        observation_weights = {
            ObservationStatus.PRESENT: 0.0,
            ObservationStatus.NOT_TESTED: 0.0,
            ObservationStatus.ABSENT: -5.0,
        }

        sev_pts = severity_weights.get(finding.severity.value, 0.0)
        conf_pts = round(finding.confidence * 25.0, 2)
        cvss_pts = round(finding.cvss_score * 2.0, 2) if finding.cvss_score is not None else 0.0
        status_pts = status_weights.get(finding.status, 0.0)
        obs_pts = observation_weights.get(finding.observation_status, 0.0)

        total = max(0.0, min(100.0, sev_pts + conf_pts + cvss_pts + status_pts + obs_pts))
        finding.priority_score = round(total, 2)

        cvss_reason = (
            f"cvss_score={finding.cvss_score:.1f} (+{cvss_pts:.2f})"
            if finding.cvss_score is not None
            else "cvss_score=none (+0.0)"
        )
        finding.priority_reasons = [
            f"severity={finding.severity.value} (+{sev_pts:.1f})",
            f"confidence={finding.confidence:.2f} (+{conf_pts:.2f})",
            cvss_reason,
            f"status={finding.status.value} (+{status_pts:.1f})",
            f"observation_status={finding.observation_status.value} ({obs_pts:+.1f})",
        ]
        return finding

    def calculate_risk(self, finding: Finding) -> Finding:
        base_scores = {
            "CRITICAL": 10.0,
            "HIGH": 8.0,
            "MEDIUM": 5.0,
            "LOW": 2.0,
            "INFO": 0.0,
        }
        base_score = base_scores.get(finding.severity.value, 0.0)
        finding.risk_score = round(base_score * finding.confidence, 2)
        self.calculate_priority(finding)
        return finding


# ==========================================
# 5. AI Analysis Layer
# ==========================================

class AIAnalysisLayer:

    def __init__(
        self,
        base_url: str = "http://127.0.0.1:8080/v1",
        *,
        model: str = "local",
        timeout: float = 60.0,
        enabled: bool = True,
        trust_env: bool = False,
        proxy: Optional[str] = None,
        api_key: Optional[str] = None,
        client: Optional[httpx.AsyncClient] = None,
    ):
        self.base_url = base_url
        self.model = model
        self.timeout = timeout
        self.enabled = enabled
        self.trust_env = trust_env
        self.proxy = proxy
        self.last_injection_flags: List[str] = []

        if client is not None:
            self.client: Optional[httpx.AsyncClient] = client
        elif self.enabled:
            headers = {"Authorization": f"Bearer {api_key}"} if api_key else None
            client_kwargs = {
                "base_url": base_url,
                "timeout": timeout,
                "trust_env": trust_env,
            }
            if proxy is not None:
                client_kwargs["proxy"] = proxy
            if headers is not None:
                client_kwargs["headers"] = headers
            self.client = httpx.AsyncClient(**client_kwargs)
        else:
            self.client = None

    async def generate_remediation(self, finding: Finding) -> Finding:
        if (
            not self.enabled
            or self.client is None
            or finding.observation_status != ObservationStatus.PRESENT
        ):
            return finding

        packet = prepare_untrusted_evidence(finding)
        self.last_injection_flags = list(packet.injection_flags)
        if packet.injection_flags:
            logger.warning(
                "Prompt injection indicators detected in finding %s: %s",
                finding.id,
                packet.injection_flags,
            )

        messages = build_ai_messages(packet)
        try:
            response = await self.client.post(
                "/chat/completions",
                json={
                    "model": self.model,
                    "messages": messages,
                    "max_tokens": 500,
                    "temperature": 0.2,
                    "response_format": {"type": "json_object"},
                },
            )
            response.raise_for_status()
            data = response.json()
            choices = data.get("choices", [])
            if not choices:
                finding.requires_human_review = True
                return finding

            message = choices[0].get("message", {})
            if message.get("tool_calls") or message.get("function_call"):
                logger.warning(
                    "Rejected LLM response for finding %s: tool_calls/function_call not permitted.",
                    finding.id,
                )
                finding.requires_human_review = True
                return finding

            content = message.get("content")
            draft, error_reason = validate_ai_draft(content, finding)
            if draft is None:
                logger.warning(
                    "Rejected LLM output for finding %s: %s",
                    finding.id,
                    error_reason,
                )
                finding.requires_human_review = True
                return finding

            finding.ai_interpretation = format_ai_interpretation(draft)
            finding.requires_human_review = True
            if not finding.remediation.strip():
                finding.remediation = "\n".join(
                    f"- {step}" for step in draft.remediation_steps
                )
        except (httpx.HTTPError, ValueError, KeyError, TypeError) as error:
            logger.warning("[AI Error] %s", error)
            finding.requires_human_review = True
        return finding

    async def close(self):
        if self.client is not None:
            await self.client.aclose()
            self.client = None


# ==========================================
# 6. Database Manager
# ==========================================

class DatabaseManager:

    def __init__(self, db_name: str = "lifecycle.db"):
        self.db_name = db_name
        self.conn = None

    async def connect(self):
        if self.conn is not None:
            return
        self.conn = await aiosqlite.connect(self.db_name)
        await self.conn.execute("PRAGMA foreign_keys = ON")
        await self.create_tables()

    async def create_tables(self):
        await self.conn.execute("""
            CREATE TABLE IF NOT EXISTS projects (
                id TEXT PRIMARY KEY,
                name TEXT
            )
        """)
        await self.conn.execute("""
            CREATE TABLE IF NOT EXISTS scans (
                id TEXT PRIMARY KEY,
                project_id TEXT NOT NULL,
                scan_date TEXT NOT NULL,
                FOREIGN KEY(project_id) REFERENCES projects(id)
            )
        """)
        await self.conn.execute("""
            CREATE TABLE IF NOT EXISTS findings (
                id TEXT PRIMARY KEY,
                project_id TEXT NOT NULL,
                fingerprint TEXT NOT NULL,
                type TEXT NOT NULL,
                target TEXT NOT NULL,
                parameter TEXT,
                method TEXT,
                current_status TEXT NOT NULL,
                first_seen TEXT,
                last_seen TEXT,
                last_scan_date TEXT,
                UNIQUE(project_id, fingerprint),
                FOREIGN KEY(project_id) REFERENCES projects(id)
            )
        """)
        await self.conn.execute("""
            CREATE TABLE IF NOT EXISTS scan_findings (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id TEXT NOT NULL,
                finding_id TEXT NOT NULL,
                observation_status TEXT NOT NULL,
                severity TEXT,
                confidence REAL,
                cvss_score REAL,
                risk_score REAL,
                priority_score REAL DEFAULT 0,
                priority_reasons TEXT DEFAULT '[]',
                cwe_id TEXT,
                source TEXT,
                remediation TEXT,
                ai_interpretation TEXT,
                requires_human_review INTEGER,
                evidence TEXT,
                recorded_at TEXT,
                ml_class TEXT,
                ml_confidence REAL,
                ml_class_suggestions TEXT DEFAULT '[]',
                ml_cwe_suggestions TEXT DEFAULT '[]',
                ml_false_positive_risk REAL,
                ml_priority_adjustment REAL DEFAULT 0,
                ml_model_version TEXT,
                ml_reasons TEXT DEFAULT '[]',
                enrichment TEXT DEFAULT '{}',
                UNIQUE(scan_id, finding_id),
                FOREIGN KEY(scan_id) REFERENCES scans(id),
                FOREIGN KEY(finding_id) REFERENCES findings(id)
            )
        """)
        async with self.conn.execute("PRAGMA table_info(scan_findings)") as cursor:
            columns = {row[1] async for row in cursor}
        scan_finding_columns = {
            "scan_id": "TEXT",
            "finding_id": "TEXT",
            "observation_status": "TEXT DEFAULT 'PRESENT'",
            "severity": "TEXT",
            "confidence": "REAL",
            "cvss_score": "REAL",
            "risk_score": "REAL",
            "priority_score": "REAL DEFAULT 0",
            "priority_reasons": "TEXT DEFAULT '[]'",
            "cwe_id": "TEXT",
            "source": "TEXT",
            "remediation": "TEXT",
            "ai_interpretation": "TEXT",
            "requires_human_review": "INTEGER DEFAULT 0",
            "evidence": "TEXT DEFAULT '[]'",
            "recorded_at": "TEXT",
            "ml_class": "TEXT",
            "ml_confidence": "REAL",
            "ml_class_suggestions": "TEXT DEFAULT '[]'",
            "ml_cwe_suggestions": "TEXT DEFAULT '[]'",
            "ml_false_positive_risk": "REAL",
            "ml_priority_adjustment": "REAL DEFAULT 0",
            "ml_model_version": "TEXT",
            "ml_reasons": "TEXT DEFAULT '[]'",
            "enrichment": "TEXT DEFAULT '{}'",
        }
        for column, definition in scan_finding_columns.items():
            if column not in columns:
                await self.conn.execute(
                    f"ALTER TABLE scan_findings ADD COLUMN {column} {definition}"
                )
        await self.conn.execute(
            "CREATE UNIQUE INDEX IF NOT EXISTS idx_scan_findings_scan_finding "
            "ON scan_findings(scan_id, finding_id)"
        )
        await self.conn.execute(
            "CREATE UNIQUE INDEX IF NOT EXISTS idx_findings_project_fingerprint "
            "ON findings(project_id, fingerprint)"
        )
        await self.conn.commit()

    async def get_active_findings(self, project_id: str) -> List[Finding]:
        findings = []
        query = """
            SELECT
                f.id,
                f.fingerprint,
                f.type,
                f.target,
                f.parameter,
                f.method,
                f.current_status,
                sf.severity,
                sf.confidence,
                sf.cvss_score,
                sf.risk_score,
                sf.priority_score,
                sf.priority_reasons,
                sf.cwe_id,
                sf.source,
                sf.remediation,
                sf.evidence,
                sf.ai_interpretation,
                sf.requires_human_review,
                sf.observation_status,
                f.first_seen,
                f.last_seen,
                sf.ml_class,
                sf.ml_confidence,
                sf.ml_class_suggestions,
                sf.ml_cwe_suggestions,
                sf.ml_false_positive_risk,
                sf.ml_priority_adjustment,
                sf.ml_model_version,
                sf.ml_reasons,
                sf.enrichment
            FROM findings f
            JOIN scan_findings sf ON f.id = sf.finding_id
            JOIN scans s ON sf.scan_id = s.id
            WHERE f.project_id = ?
                AND f.current_status IN (
                    'OPEN',
                    'CONFIRMED',
                    'REOPENED',
                    'FIXED',
                    'FALSE_POSITIVE'
                )
                AND sf.id = (
                    SELECT sf2.id
                    FROM scan_findings sf2
                    JOIN scans s2 ON sf2.scan_id = s2.id
                    WHERE sf2.finding_id = f.id
                    ORDER BY s2.scan_date DESC, s2.rowid DESC, sf2.id DESC
                    LIMIT 1
                )
        """
        async with self.conn.execute(query, (project_id,)) as cursor:
            async for row in cursor:
                findings.append(
                    Finding(
                        id=row[0],
                        fingerprint=row[1],
                        type=row[2],
                        target=row[3],
                        parameter=row[4] or "UNKNOWN",
                        method=row[5],
                        status=FindingStatus(row[6]),
                        severity=(Severity(row[7]) if row[7] else Severity.INFO),
                        confidence=(row[8] if row[8] is not None else 1.0),
                        cvss_score=row[9],
                        risk_score=row[10] or 0.0,
                        priority_score=row[11] or 0.0,
                        priority_reasons=(
                            json.loads(row[12]) if row[12] else []
                        ),
                        cwe_id=row[13],
                        source=row[14] or "DB",
                        remediation=row[15] or "",
                        evidence=(json.loads(row[16]) if row[16] else []),
                        ai_interpretation=row[17],
                        requires_human_review=bool(row[18]),
                        observation_status=(
                            ObservationStatus(row[19])
                            if row[19]
                            else ObservationStatus.PRESENT
                        ),
                        first_seen=row[20],
                        last_seen=row[21],
                        ml_class=row[22],
                        ml_confidence=row[23],
                        ml_class_suggestions=(json.loads(row[24]) if row[24] else []),
                        ml_cwe_suggestions=(json.loads(row[25]) if row[25] else []),
                        ml_false_positive_risk=row[26],
                        ml_priority_adjustment=row[27] or 0.0,
                        ml_model_version=row[28],
                        ml_reasons=(json.loads(row[29]) if row[29] else []),
                        enrichment=(json.loads(row[30]) if len(row) > 30 and row[30] else {}),
                    )
                )
        return findings

    async def save_scan(
        self,
        project_id: str,
        scan_id: str,
        scan_date: str,
        findings: List[Finding],
    ):
        scan_date = normalize_scan_date(scan_date)
        try:
            async with self.conn.execute(
                "SELECT project_id, scan_date FROM scans WHERE id = ?",
                (scan_id,),
            ) as cursor:
                existing_scan = await cursor.fetchone()

            if existing_scan:
                if existing_scan[0] != project_id:
                    raise ValueError(
                        f"Scan ID '{scan_id}' belongs to another project."
                    )
                if existing_scan[1] != scan_date:
                    raise ValueError(
                        f"Scan ID '{scan_id}' already exists with a different date."
                    )

            await self.conn.execute(
                "INSERT OR IGNORE INTO projects (id, name) VALUES (?, ?)",
                (project_id, f"Project {project_id}"),
            )
            await self.conn.execute(
                "INSERT OR IGNORE INTO scans (id, project_id, scan_date) VALUES (?, ?, ?)",
                (scan_id, project_id, scan_date),
            )

            for finding in findings:
                if not finding.fingerprint:
                    raise ValueError("Finding fingerprint is missing.")
                observation = finding.observation_status.value

                await self.conn.execute("""
                    INSERT INTO findings (
                        id,
                        project_id,
                        fingerprint,
                        type,
                        target,
                        parameter,
                        method,
                        current_status,
                        first_seen,
                        last_seen,
                        last_scan_date
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(project_id, fingerprint)
                    DO UPDATE SET
                        current_status = CASE
                            WHEN ? > COALESCE(findings.last_scan_date, '')
                            THEN
                                CASE
                                    WHEN ? = 'NOT_TESTED'
                                        THEN findings.current_status
                                    WHEN findings.current_status = 'FALSE_POSITIVE'
                                        THEN 'FALSE_POSITIVE'
                                    WHEN ? = 'ABSENT'
                                        THEN 'FIXED'
                                    WHEN (
                                        findings.current_status = 'FIXED'
                                        AND ? = 'PRESENT'
                                    )
                                        THEN 'REOPENED'
                                    WHEN ? = 'PRESENT'
                                        THEN findings.current_status
                                    ELSE findings.current_status
                                END
                            ELSE findings.current_status
                        END,
                        last_seen = CASE
                            WHEN (
                                ? = 'PRESENT'
                                AND ? > COALESCE(findings.last_scan_date, '')
                            )
                            THEN excluded.last_seen
                            ELSE findings.last_seen
                        END,
                        last_scan_date = CASE
                            WHEN ? > COALESCE(findings.last_scan_date, '')
                            THEN excluded.last_scan_date
                            ELSE findings.last_scan_date
                        END
                """, (
                    finding.id,
                    project_id,
                    finding.fingerprint,
                    finding.type,
                    finding.target,
                    finding.parameter,
                    finding.method,
                    finding.status.value,
                    finding.first_seen or scan_date,
                    finding.last_seen or scan_date,
                    scan_date,
                    scan_date,
                    observation,
                    observation,
                    observation,
                    observation,
                    observation,
                    scan_date,
                    scan_date,
                ))

                async with self.conn.execute(
                    "SELECT id FROM findings WHERE project_id = ? AND fingerprint = ?",
                    (project_id, finding.fingerprint),
                ) as cursor:
                    row = await cursor.fetchone()
                if not row:
                    raise RuntimeError("Could not retrieve persistent finding ID.")
                actual_finding_id = row[0]

                await self.conn.execute("""
                    INSERT INTO scan_findings (
                        scan_id,
                        finding_id,
                        observation_status,
                        severity,
                        confidence,
                        cvss_score,
                        risk_score,
                        priority_score,
                        priority_reasons,
                        cwe_id,
                        source,
                        remediation,
                        ai_interpretation,
                        requires_human_review,
                        evidence,
                        recorded_at,
                        ml_class,
                        ml_confidence,
                        ml_class_suggestions,
                        ml_cwe_suggestions,
                        ml_false_positive_risk,
                        ml_priority_adjustment,
                        ml_model_version,
                        ml_reasons,
                        enrichment
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(scan_id, finding_id)
                    DO UPDATE SET
                        observation_status = excluded.observation_status,
                        severity = excluded.severity,
                        confidence = excluded.confidence,
                        cvss_score = excluded.cvss_score,
                        risk_score = excluded.risk_score,
                        priority_score = excluded.priority_score,
                        priority_reasons = excluded.priority_reasons,
                        cwe_id = excluded.cwe_id,
                        source = excluded.source,
                        remediation = excluded.remediation,
                        ai_interpretation = excluded.ai_interpretation,
                        requires_human_review = excluded.requires_human_review,
                        evidence = excluded.evidence,
                        recorded_at = excluded.recorded_at,
                        ml_class = excluded.ml_class,
                        ml_confidence = excluded.ml_confidence,
                        ml_class_suggestions = excluded.ml_class_suggestions,
                        ml_cwe_suggestions = excluded.ml_cwe_suggestions,
                        ml_false_positive_risk = excluded.ml_false_positive_risk,
                        ml_priority_adjustment = excluded.ml_priority_adjustment,
                        ml_model_version = excluded.ml_model_version,
                        ml_reasons = excluded.ml_reasons,
                        enrichment = excluded.enrichment
                """, (
                    scan_id,
                    actual_finding_id,
                    observation,
                    finding.severity.value,
                    finding.confidence,
                    finding.cvss_score,
                    finding.risk_score,
                    finding.priority_score,
                    json.dumps(finding.priority_reasons),
                    finding.cwe_id,
                    finding.source,
                    finding.remediation,
                    finding.ai_interpretation,
                    int(finding.requires_human_review),
                    json.dumps(finding.evidence),
                    scan_date,
                    finding.ml_class,
                    finding.ml_confidence,
                    json.dumps(finding.ml_class_suggestions),
                    json.dumps(finding.ml_cwe_suggestions),
                    finding.ml_false_positive_risk,
                    finding.ml_priority_adjustment,
                    finding.ml_model_version,
                    json.dumps(finding.ml_reasons),
                    json.dumps(finding.enrichment or {}),
                ))
            await self.conn.commit()
        except Exception as error:
            await self.conn.rollback()
            print(f"[DB Error] {error}")
            raise

    async def close(self):
        if self.conn:
            await self.conn.close()
            self.conn = None


# ==========================================
# 7. Reporting Engine
# ==========================================

class ReportingEngine:

    @staticmethod
    def generate_json_report(findings: List[Finding]) -> str:
        return json.dumps(
            [finding.model_dump(mode="json") for finding in findings],
            indent=4,
            ensure_ascii=False,
        )


# ==========================================
# 8. Findings Pipeline
# ==========================================

class FindingsPipeline:

    def __init__(
        self,
        db_name: str = "lifecycle.db",
        enable_ai: bool = True,
        *,
        ai_concurrency: int = 3,
        ai_layer: Optional[AIAnalysisLayer] = None,
        browser_disable_sandbox_for_dev: bool = False,
        ml_triage: Any = None,
        enricher: Any = None,
        enrich_findings: bool = True,
    ):
        self.dedup_engine = DeduplicationEngine()
        self.risk_engine = RiskScoringEngine()
        self.ai_layer = ai_layer or AIAnalysisLayer(enabled=enable_ai)
        self.db_manager = DatabaseManager(db_name)
        self.enable_ai = enable_ai
        self.browser_disable_sandbox_for_dev = bool(browser_disable_sandbox_for_dev)
        self.ml_triage = ml_triage
        if enricher is not None:
            self.enricher = enricher
        elif enrich_findings:
            if ml_triage is not None:
                # Explicitly injected ML model wins over the default artifact.
                from enrichment import FindingEnricher
                self.enricher = FindingEnricher(ml_triage=ml_triage)
            else:
                from enrichment import default_enricher
                self.enricher = default_enricher()
        else:
            self.enricher = None
        self.ai_semaphore = asyncio.Semaphore(ai_concurrency)

    @classmethod
    def from_settings(cls, settings: "Settings") -> "FindingsPipeline":
        ai_layer = AIAnalysisLayer(
            base_url=settings.ai.base_url,
            model=settings.ai.model,
            timeout=settings.ai.timeout_seconds,
            enabled=settings.ai.enabled,
            trust_env=settings.ai.trust_env,
            proxy=settings.ai.proxy,
            api_key=settings.ai.get_api_key(),
        )
        from enrichment import EnrichmentOptions, FindingEnricher
        enricher = FindingEnricher(EnrichmentOptions.from_settings(settings))
        ml_triage = None
        if getattr(settings, "ml", None) is not None and settings.ml.enabled:
            from ml_triage import MLTriage
            ml_triage = MLTriage.try_from_path(settings.ml.model_path)
            if ml_triage is None:
                logger.warning(
                    "ML triage enabled but artifact missing/corrupt at %s; continuing without ML",
                    settings.ml.model_path,
                )
        return cls(
            db_name=settings.database.path,
            enable_ai=settings.ai.enabled,
            ai_concurrency=settings.scan.max_concurrency,
            ai_layer=ai_layer,
            browser_disable_sandbox_for_dev=settings.scan.browser_disable_sandbox_for_dev,
            ml_triage=ml_triage,
            enricher=enricher,
        )

    async def analyze_with_limit(self, finding: Finding) -> Finding:
        if not self.enable_ai:
            return finding
        async with self.ai_semaphore:
            return await self.ai_layer.generate_remediation(finding)

    async def process(
        self,
        project_id: str,
        scan_id: str,
        scan_date: str,
        tested_fingerprints: Set[str],
        raw_findings: List[Finding],
        *,
        lifecycle_sources: Optional[Set[str]] = None,
    ) -> List[Finding]:
        scan_date = normalize_scan_date(scan_date)
        print(f"\n[*] Starting scan '{scan_id}' for project '{project_id}'")

        unique_findings = self.dedup_engine.deduplicate(raw_findings)
        current_fingerprints = {finding.fingerprint for finding in unique_findings}
        previous_findings = await self.db_manager.get_active_findings(project_id)
        previous_by_fingerprint = {
            finding.fingerprint: finding for finding in previous_findings
        }

        for finding in unique_findings:
            previous = previous_by_fingerprint.get(finding.fingerprint)
            if previous:
                if previous.status == FindingStatus.FIXED:
                    finding.status = FindingStatus.REOPENED
                elif previous.status in (
                    FindingStatus.CONFIRMED,
                    FindingStatus.REOPENED,
                    FindingStatus.FALSE_POSITIVE,
                ):
                    finding.status = previous.status
                elif finding.status != FindingStatus.CONFIRMED:
                    finding.status = FindingStatus.OPEN
                finding.first_seen = previous.first_seen
                finding.last_seen = scan_date
            else:
                finding.first_seen = scan_date
                finding.last_seen = scan_date

        for previous in previous_findings:
            fingerprint = previous.fingerprint
            if fingerprint in current_fingerprints:
                continue
            if lifecycle_sources is not None:
                previous_sources = {
                    item.strip() for item in previous.source.split(",") if item.strip()
                }
                if not previous_sources.intersection(lifecycle_sources):
                    continue
            inferred = previous.model_copy(deep=True)
            if fingerprint in tested_fingerprints:
                print(f"[*] ABSENT: {previous.type} on {previous.target}")
                inferred.observation_status = ObservationStatus.ABSENT
                if inferred.status != FindingStatus.FALSE_POSITIVE:
                    inferred.status = FindingStatus.FIXED
                inferred.evidence = [
                    "The relevant test was executed. The finding was not detected."
                ]
                inferred.ai_interpretation = None
                inferred.requires_human_review = False
            else:
                print(f"[*] NOT_TESTED: {previous.type} on {previous.target}")
                inferred.observation_status = ObservationStatus.NOT_TESTED
                inferred.evidence = [
                    "The relevant test was not executed during this scan."
                ]
            unique_findings.append(inferred)

        for finding in unique_findings:
            self.risk_engine.calculate_risk(finding)
        # Unified advisory enrichment: every PRESENT finding from every
        # source (DAST/SAST/SCA/authz/Nuclei/retest) passes ML + lookup +
        # ML-guided RAG here, once, before persistence. ABSENT/NOT_TESTED
        # keep their previous enrichment and are never reclassified.
        present = [
            f for f in unique_findings
            if f.observation_status == ObservationStatus.PRESENT
        ]
        if self.enricher is not None:
            try:
                self.enricher.enrich_findings(present)
            except Exception as exc:  # enrichment must never block lifecycle
                logger.warning("enrichment failed, continuing: %s", type(exc).__name__)
        elif self.ml_triage is not None:
            from ml_triage import annotate_findings
            annotate_findings(unique_findings, self.ml_triage)

        # Explicitly schedule AI only for PRESENT findings. The full finding
        # list is retained because analyze_with_limit mutates PRESENT findings
        # in place; ABSENT and NOT_TESTED must still be persisted.
        remediated_findings = unique_findings
        ai_tasks = [
            self.analyze_with_limit(finding)
            for finding in remediated_findings
            if finding.observation_status == ObservationStatus.PRESENT
        ]
        await asyncio.gather(*ai_tasks)

        await self.db_manager.save_scan(
            project_id=project_id,
            scan_id=scan_id,
            scan_date=scan_date,
            findings=remediated_findings,
        )

        report = ReportingEngine.generate_json_report(remediated_findings)
        report_path = f"report_{scan_id}.json"
        with open(report_path, "w", encoding="utf-8") as file:
            file.write(report)
        print(f"[*] Report saved: {report_path}")
        return remediated_findings

    async def close(self):
        await self.ai_layer.close()
        await self.db_manager.close()


# ==========================================
# 9. Test Utilities
# ==========================================

def get_test_fingerprint(
    engine: DeduplicationEngine,
    target: str,
    method: str = "GET",
    finding_type: str = "SQL_INJECTION",
    parameter: str = "id",
) -> str:
    test_finding = Finding(
        type=finding_type,
        target=target,
        method=method,
        parameter=parameter,
        severity=Severity.INFO,
        confidence=1.0,
        source="COVERAGE_TEST",
    )
    return engine.generate_fingerprint(test_finding)


# ==========================================
# 10. Lifecycle Test
# ==========================================

async def main():
    pipeline = FindingsPipeline(db_name=":memory:", enable_ai=False)
    project_id = "proj_1"
    target = "/api/users"
    fingerprint = get_test_fingerprint(
        pipeline.dedup_engine,
        target=target,
        method="GET",
        finding_type="SQL_INJECTION",
        parameter="id",
    )
    try:
        await pipeline.db_manager.connect()

        print("\n========== SCAN 1 ==========")
        scan1_findings = [
            Finding(
                type="SQL_INJECTION",
                target=target,
                method="GET",
                parameter="id",
                severity=Severity.HIGH,
                confidence=0.90,
                source="ADAPTER_1",
                status=FindingStatus.OPEN,
                evidence=["SQL error returned after injection test."],
            )
        ]
        await pipeline.process(
            project_id=project_id,
            scan_id="scan_1",
            scan_date="2026-09-01T10:00:00Z",
            tested_fingerprints={fingerprint},
            raw_findings=scan1_findings,
        )

        print("\n========== SCAN 2 ==========")
        await pipeline.process(
            project_id=project_id,
            scan_id="scan_2",
            scan_date="2026-09-02T10:00:00Z",
            tested_fingerprints={fingerprint},
            raw_findings=[],
        )

        print("\n========== SCAN 3 ==========")
        await pipeline.process(
            project_id=project_id,
            scan_id="scan_3",
            scan_date="2026-09-03T10:00:00Z",
            tested_fingerprints=set(),
            raw_findings=[],
        )

        print("\n========== SCAN 4 ==========")
        scan4_findings = [
            Finding(
                type="SQL_INJECTION",
                target=target,
                method="GET",
                parameter="id",
                severity=Severity.HIGH,
                confidence=0.95,
                source="ADAPTER_2",
                status=FindingStatus.CONFIRMED,
                evidence=["SQL injection reproduced during retest."],
            )
        ]
        await pipeline.process(
            project_id=project_id,
            scan_id="scan_4",
            scan_date="2026-09-04T10:00:00Z",
            tested_fingerprints={fingerprint},
            raw_findings=scan4_findings,
        )

        print("\n========== FINAL RESULT ==========")
        final_findings = await pipeline.db_manager.get_active_findings(project_id)
        for finding in final_findings:
            print(f"Finding: {finding.type}")
            print(f"Target: {finding.target}")
            print(f"Status: {finding.status.value}")
            print(f"Observation: {finding.observation_status.value}")
            print(f"Severity: {finding.severity.value}")
            print(f"Risk Score: {finding.risk_score}")
            print("-" * 40)

        assert len(final_findings) == 1
        assert final_findings[0].status == FindingStatus.REOPENED
        print("\n[SUCCESS] Lifecycle test passed.")
    finally:
        await pipeline.close()


if __name__ == "__main__":
    asyncio.run(main())