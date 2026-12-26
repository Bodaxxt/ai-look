"""Declarative Multi-Identity Authorization Intelligence & Verifier (Phase 23).

Closes the ``authz.matrix`` orchestration gap without status-only heuristics:
- ``DeclarativeAuthzSpec`` forbids undeclared fields and captures expected
  owner, required roles, policy kind, and deterministic evidence extraction rules.
- Incomplete specs (``UNKNOWN_POLICY`` or missing markers AND JSON ID/owner rules)
  always yield ``INCONCLUSIVE`` / ``MISSING_PREREQUISITES`` — never Findings.
- SPA HTML fallback shells on HTTP 200 are explicitly rejected.
- All traffic routes through ``BaseVulnerabilityAdapter.execute_request`` and
  ``SessionVault.headers_for_request`` across 2 interleaved verification rounds.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from pydantic import BaseModel, ConfigDict, Field

from core_engine import DeduplicationEngine

from .auth_session import SessionVault
from .budget import BudgetManager
from .exposure_assessor import _is_spa_shell
from .framework import AttemptStatus, BaseVulnerabilityAdapter, TestRequest, TestResponse, response_is_analyzable
from .redaction import redact_url
from .verification import VerificationOutcome, VerificationReport


class AuthzPolicyKind(str, Enum):
    OWNER_ONLY = "OWNER_ONLY"
    ROLE_RESTRICTED = "ROLE_RESTRICTED"
    AUTHENTICATED_ANY = "AUTHENTICATED_ANY"
    PUBLIC_READ_AUTH_WRITE = "PUBLIC_READ_AUTH_WRITE"
    UNKNOWN_POLICY = "UNKNOWN_POLICY"


class AuthzClassification(str, Enum):
    AUTHORIZED_OWNER_ACCESS = "AUTHORIZED_OWNER_ACCESS"
    LEGITIMATE_PUBLIC_ACCESS = "LEGITIMATE_PUBLIC_ACCESS"
    PROPERLY_DENIED = "PROPERLY_DENIED"
    UNAUTHORIZED_CROSS_USER_ACCESS = "UNAUTHORIZED_CROSS_USER_ACCESS"
    ROLE_ESCALATION_BFLA = "ROLE_ESCALATION_BFLA"
    ANONYMOUS_UNAUTHORIZED_ACCESS = "ANONYMOUS_UNAUTHORIZED_ACCESS"
    INCONCLUSIVE_ACCESS = "INCONCLUSIVE_ACCESS"
    MISSING_PREREQUISITES = "MISSING_PREREQUISITES"


class IdentityRoleKind(str, Enum):
    ANONYMOUS = "ANONYMOUS"
    USER_A = "USER_A"
    USER_B = "USER_B"
    RESOURCE_OWNER = "RESOURCE_OWNER"
    ADMINISTRATOR = "ADMINISTRATOR"
    READ_ONLY = "READ_ONLY"
    CUSTOM = "CUSTOM"


class AuthzEvidenceExtractionRule(BaseModel):
    model_config = ConfigDict(extra="forbid")

    synthetic_markers: Tuple[str, ...] = ()
    json_id_field: Optional[str] = None
    json_owner_path: Optional[str] = None
    sensitive_fields: Tuple[str, ...] = ()
    nonexistent_control_url: Optional[str] = None
    actor_self_control_url: Optional[str] = None

    def has_deterministic_rule(self) -> bool:
        return bool(self.synthetic_markers or self.json_id_field or self.json_owner_path)


class DeclarativeAuthzSpec(BaseModel):
    model_config = ConfigDict(extra="forbid")

    spec_id: str = Field(min_length=1)
    endpoint_url: str = Field(min_length=1)
    method: str = "GET"
    resource_type: str = "object"
    resource_id: str = ""
    owner_identity: str = "user_a"
    comparison_identities: Tuple[str, ...] = ("user_b", "anonymous")
    required_roles: Tuple[str, ...] = ()
    allowed_operations: Tuple[str, ...] = ("GET",)
    requires_authentication: bool = True
    policy_kind: AuthzPolicyKind = AuthzPolicyKind.OWNER_ONLY
    evidence_rules: AuthzEvidenceExtractionRule = Field(default_factory=AuthzEvidenceExtractionRule)

    def has_complete_contract(self) -> bool:
        if self.policy_kind == AuthzPolicyKind.UNKNOWN_POLICY:
            return False
        if self.policy_kind in (AuthzPolicyKind.OWNER_ONLY, AuthzPolicyKind.ROLE_RESTRICTED):
            return self.evidence_rules.has_deterministic_rule()
        return True


def load_authz_specs_file(path: str | Path) -> List[DeclarativeAuthzSpec]:
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    items = raw.get("specs") if isinstance(raw, dict) else raw
    if not isinstance(items, list):
        raise ValueError("authz specs file must contain a JSON list or {'specs': [...]}")
    return [DeclarativeAuthzSpec.model_validate(item) for item in items]


@dataclass(frozen=True)
class IdentityCatalogEntry:
    identity_id: str
    role_kind: IdentityRoleKind
    role_name: str
    is_privileged: bool = False


class IdentityCatalog:
    """Tracks standard & custom logical identities linked to SessionVault."""

    def __init__(self) -> None:
        self._entries: Dict[str, IdentityCatalogEntry] = {
            "anonymous": IdentityCatalogEntry("anonymous", IdentityRoleKind.ANONYMOUS, "anonymous", False),
        }

    def register(self, identity_id: str, role_kind: IdentityRoleKind, role_name: str, *, is_privileged: bool = False) -> None:
        self._entries[identity_id] = IdentityCatalogEntry(identity_id, role_kind, role_name, is_privileged)

    def get(self, identity_id: str) -> Optional[IdentityCatalogEntry]:
        return self._entries.get(identity_id)

    def all_entries(self) -> List[IdentityCatalogEntry]:
        return list(self._entries.values())


@dataclass(frozen=True)
class AuthzComparisonRecord:
    spec_id: str
    request_identity: str
    resource_owner: str
    resource_id: str
    expected_access: str
    observed_status: Optional[int]
    returned_resource_id: Optional[str]
    returned_owner_metadata: Optional[str]
    matched_object_fields: Tuple[str, ...]
    evidence_sha256: Optional[str]
    classification: AuthzClassification
    verification_outcome: VerificationOutcome
    reason: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "spec_id": self.spec_id,
            "request_identity": self.request_identity,
            "resource_owner": self.resource_owner,
            "resource_id": self.resource_id,
            "expected_access": self.expected_access,
            "observed_status": self.observed_status,
            "returned_resource_id": self.returned_resource_id,
            "returned_owner_metadata": self.returned_owner_metadata,
            "matched_object_fields": list(self.matched_object_fields),
            "evidence_sha256": self.evidence_sha256,
            "classification": self.classification.value,
            "verification_outcome": self.verification_outcome.value,
            "reason": self.reason,
        }


def _extract_json_path(obj: Any, dotted_path: Optional[str]) -> Optional[str]:
    if not dotted_path or not isinstance(obj, (dict, list)):
        return None
    cur = obj
    for seg in dotted_path.split("."):
        if isinstance(cur, dict) and seg in cur:
            cur = cur[seg]
        else:
            return None
    if cur is None:
        return None
    return str(cur)


def _extract_object_evidence(body: str, rules: AuthzEvidenceExtractionRule) -> Tuple[Optional[str], Optional[str], Tuple[str, ...]]:
    matched: List[str] = []
    for m in rules.synthetic_markers:
        if m and m in (body or ""):
            matched.append(f"marker:{m[:24]}")
    ret_id: Optional[str] = None
    ret_owner: Optional[str] = None
    try:
        parsed = json.loads(body or "")
    except ValueError:
        parsed = None
    if isinstance(parsed, dict):
        ret_id = _extract_json_path(parsed, rules.json_id_field)
        ret_owner = _extract_json_path(parsed, rules.json_owner_path)
        for sf in rules.sensitive_fields:
            if _extract_json_path(parsed, sf) is not None:
                matched.append(f"field:{sf}")
    return ret_id, ret_owner, tuple(matched)


class AuthzIntelligenceVerifier(BaseVulnerabilityAdapter):
    """Deterministic multi-identity verifier backed by SessionVault & RequestEngine."""

    def __init__(
        self,
        request_engine: Any,
        scope_engine: Any,
        vault: SessionVault,
        *,
        budget_manager: BudgetManager,
        scan_id: str,
        verification_rounds: int = 2,
        max_concurrent_requests: int = 3,
    ) -> None:
        super().__init__(
            request_engine=request_engine,
            scope_engine=scope_engine,
            budget_manager=budget_manager,
            scan_id=scan_id,
            max_concurrent_requests=max_concurrent_requests,
        )
        self.vault = vault
        self.verification_rounds = max(2, int(verification_rounds))
        self._dedup = DeduplicationEngine()

    async def _send_as(self, identity_id: str, url: str, method: str) -> Tuple[Optional[TestResponse], str, AttemptStatus]:
        headers = await self.vault.headers_for_request(identity_id, url, method)
        if headers is None:
            return None, f"identity {identity_id!r} unavailable, expired, revoked, or out-of-scope", AttemptStatus.SCOPE_REJECTED
        out = await self.execute_request(TestRequest(url=url, method=method, headers=headers, follow_redirects=False))
        return out.response, out.reason, out.status

    def _expected_allowed(self, spec: DeclarativeAuthzSpec, identity_id: str) -> bool:
        if spec.policy_kind == AuthzPolicyKind.PUBLIC_READ_AUTH_WRITE and spec.method.upper() == "GET":
            return True
        if identity_id == spec.owner_identity:
            return True
        if identity_id == "anonymous":
            return not spec.requires_authentication
        if spec.policy_kind == AuthzPolicyKind.AUTHENTICATED_ANY:
            return True
        if spec.policy_kind == AuthzPolicyKind.ROLE_RESTRICTED and spec.required_roles:
            prof = self.vault.get_profile(identity_id)
            return bool(prof and prof.role in spec.required_roles)
        return False

    def _finding_type_for(self, spec: DeclarativeAuthzSpec, actor: str) -> Tuple[str, str, AuthzClassification]:
        if actor == "anonymous":
            return "BROKEN_AUTHENTICATION", "CWE-306", AuthzClassification.ANONYMOUS_UNAUTHORIZED_ACCESS
        if spec.policy_kind == AuthzPolicyKind.ROLE_RESTRICTED:
            return "BROKEN_FUNCTION_LEVEL_AUTHORIZATION", "CWE-862", AuthzClassification.ROLE_ESCALATION_BFLA
        return "BROKEN_OBJECT_LEVEL_AUTHORIZATION", "CWE-639", AuthzClassification.UNAUTHORIZED_CROSS_USER_ACCESS

    async def verify_spec(self, spec: DeclarativeAuthzSpec) -> Tuple[List[AuthzComparisonRecord], List[VerificationReport]]:
        comparisons: List[AuthzComparisonRecord] = []
        reports: List[VerificationReport] = []
        method = spec.method.upper()
        red_url = redact_url(spec.endpoint_url)

        if not spec.has_complete_contract():
            fp = self._dedup.fingerprint_for(method, red_url, "BROKEN_OBJECT_LEVEL_AUTHORIZATION", spec.spec_id)
            comparisons.append(AuthzComparisonRecord(
                spec.spec_id, spec.owner_identity, spec.owner_identity, spec.resource_id,
                "UNKNOWN", None, None, None, (), None,
                AuthzClassification.MISSING_PREREQUISITES, VerificationOutcome.INCONCLUSIVE,
                "incomplete DeclarativeAuthzSpec (UNKNOWN_POLICY or missing evidence extraction rules)",
            ))
            reports.append(VerificationReport(
                candidate_fingerprint=fp, finding_fingerprint=fp,
                finding_type="BROKEN_OBJECT_LEVEL_AUTHORIZATION", target=red_url,
                parameter=spec.spec_id, method=method, strategy="authz_intelligence_v1",
                outcome=VerificationOutcome.INCONCLUSIVE,
                reason="missing expected permission or deterministic evidence extraction rules",
                cwe_id="CWE-639", severity="HIGH",
            ))
            return comparisons, reports

        # Baseline owner exchange (confirms live object & extracts baseline owner/id).
        owner_resp, owner_msg, owner_st = await self._send_as(spec.owner_identity, spec.endpoint_url, method)
        if owner_st in (AttemptStatus.SCOPE_REJECTED, AttemptStatus.WAF_BLOCKED):
            fp = self._dedup.fingerprint_for(method, red_url, "BROKEN_OBJECT_LEVEL_AUTHORIZATION", spec.spec_id)
            reports.append(VerificationReport(
                candidate_fingerprint=fp, finding_fingerprint=fp,
                finding_type="BROKEN_OBJECT_LEVEL_AUTHORIZATION", target=red_url,
                parameter=spec.spec_id, method=method, strategy="authz_intelligence_v1",
                outcome=VerificationOutcome.BLOCKED, reason=owner_msg, cwe_id="CWE-639", severity="HIGH",
            ))
            return comparisons, reports
        if owner_st != AttemptStatus.OK or owner_resp is None or not response_is_analyzable(owner_resp):
            fp = self._dedup.fingerprint_for(method, red_url, "BROKEN_OBJECT_LEVEL_AUTHORIZATION", spec.spec_id)
            comparisons.append(AuthzComparisonRecord(
                spec.spec_id, spec.owner_identity, spec.owner_identity, spec.resource_id,
                "ALLOW", owner_resp.status_code if owner_resp else None, None, None, (), None,
                AuthzClassification.INCONCLUSIVE_ACCESS, VerificationOutcome.INCONCLUSIVE,
                f"owner baseline exchange incomplete: {owner_msg}",
            ))
            reports.append(VerificationReport(
                candidate_fingerprint=fp, finding_fingerprint=fp,
                finding_type="BROKEN_OBJECT_LEVEL_AUTHORIZATION", target=red_url,
                parameter=spec.spec_id, method=method, strategy="authz_intelligence_v1",
                outcome=VerificationOutcome.INCONCLUSIVE, request_count=1 if owner_resp else 0,
                reason=f"owner baseline exchange incomplete: {owner_msg}",
                cwe_id="CWE-639", severity="HIGH",
            ))
            return comparisons, reports
        if _is_spa_shell(owner_resp.body or ""):
            fp = self._dedup.fingerprint_for(method, red_url, "BROKEN_OBJECT_LEVEL_AUTHORIZATION", spec.spec_id)
            comparisons.append(AuthzComparisonRecord(
                spec.spec_id, spec.owner_identity, spec.owner_identity, spec.resource_id,
                "ALLOW", owner_resp.status_code, None, None, (), None,
                AuthzClassification.INCONCLUSIVE_ACCESS, VerificationOutcome.INCONCLUSIVE,
                "owner endpoint returned SPA HTML fallback shell rather than API resource",
            ))
            reports.append(VerificationReport(
                candidate_fingerprint=fp, finding_fingerprint=fp,
                finding_type="BROKEN_OBJECT_LEVEL_AUTHORIZATION", target=red_url,
                parameter=spec.spec_id, method=method, strategy="authz_intelligence_v1",
                outcome=VerificationOutcome.INCONCLUSIVE, request_count=1,
                reason="endpoint returned SPA HTML fallback shell; status 200 alone is insufficient",
                cwe_id="CWE-639", severity="HIGH",
            ))
            return comparisons, reports

        owner_id_val, owner_meta_val, owner_fields = _extract_object_evidence(owner_resp.body or "", spec.evidence_rules)
        comparisons.append(AuthzComparisonRecord(
            spec.spec_id, spec.owner_identity, spec.owner_identity, spec.resource_id or (owner_id_val or ""),
            "ALLOW", owner_resp.status_code, owner_id_val, owner_meta_val, owner_fields,
            hashlib.sha256((owner_resp.body or "").encode("utf-8")).hexdigest(),
            AuthzClassification.AUTHORIZED_OWNER_ACCESS, VerificationOutcome.REJECTED,
            "owner baseline succeeded",
        ))

        for actor in spec.comparison_identities:
            expected_allow = self._expected_allowed(spec, actor)
            ftype, cwe, fail_class = self._finding_type_for(spec, actor)
            fp = self._dedup.fingerprint_for(method, red_url, ftype, f"{spec.spec_id}:{actor}")

            if expected_allow:
                pub_resp, pub_msg, pub_st = await self._send_as(actor, spec.endpoint_url, method)
                if pub_st == AttemptStatus.OK and pub_resp is not None and pub_resp.status_code == 200 and not _is_spa_shell(pub_resp.body or ""):
                    comparisons.append(AuthzComparisonRecord(
                        spec.spec_id, actor, spec.owner_identity, spec.resource_id,
                        "ALLOW", pub_resp.status_code, owner_id_val, owner_meta_val, (),
                        None, AuthzClassification.LEGITIMATE_PUBLIC_ACCESS, VerificationOutcome.REJECTED,
                        f"{actor} access permitted by declared policy {spec.policy_kind.value}",
                    ))
                    reports.append(VerificationReport(
                        candidate_fingerprint=fp, finding_fingerprint=fp,
                        finding_type=ftype, target=red_url, parameter=f"{spec.spec_id}:{actor}",
                        method=method, strategy="authz_intelligence_v1",
                        outcome=VerificationOutcome.REJECTED, request_count=2, rounds_completed=1,
                        reason=f"authorized access under policy {spec.policy_kind.value}",
                        cwe_id=cwe, severity="INFO",
                    ))
                continue

            # Negative control (optional non-existent URL)
            req_count = 1
            if spec.evidence_rules.nonexistent_control_url:
                neg_resp, neg_msg, neg_st = await self._send_as(actor, spec.evidence_rules.nonexistent_control_url, method)
                req_count += 1 if neg_resp is not None else 0
                if neg_st == AttemptStatus.OK and neg_resp is not None and not _is_spa_shell(neg_resp.body or ""):
                    _, _, neg_fields = _extract_object_evidence(neg_resp.body or "", spec.evidence_rules)
                    if any(f.startswith("marker:") for f in neg_fields):
                        reports.append(VerificationReport(
                            candidate_fingerprint=fp, finding_fingerprint=fp,
                            finding_type=ftype, target=red_url, parameter=f"{spec.spec_id}:{actor}",
                            method=method, strategy="authz_intelligence_v1",
                            outcome=VerificationOutcome.INCONCLUSIVE, request_count=req_count,
                            reason="nonexistent control unexpectedly returned synthetic marker",
                            cwe_id=cwe, severity="HIGH",
                        ))
                        continue

            # Two interleaved rounds proving exact object/ownership leak (never status-only).
            leaked_rounds = 0
            denied_rounds = 0
            last_status: Optional[int] = None
            last_ret_id: Optional[str] = None
            last_ret_owner: Optional[str] = None
            last_fields: Tuple[str, ...] = ()
            round_digests: List[str] = []
            aborted: Optional[VerificationReport] = None

            for _rnd in range(self.verification_rounds):
                atk_resp, atk_msg, atk_st = await self._send_as(actor, spec.endpoint_url, method)
                req_count += 1 if atk_resp is not None else 0
                if atk_st in (AttemptStatus.SCOPE_REJECTED, AttemptStatus.WAF_BLOCKED):
                    aborted = VerificationReport(
                        candidate_fingerprint=fp, finding_fingerprint=fp,
                        finding_type=ftype, target=red_url, parameter=f"{spec.spec_id}:{actor}",
                        method=method, strategy="authz_intelligence_v1",
                        outcome=VerificationOutcome.BLOCKED, request_count=req_count,
                        reason=atk_msg, cwe_id=cwe, severity="HIGH",
                    )
                    break
                if atk_st != AttemptStatus.OK or atk_resp is None or not response_is_analyzable(atk_resp):
                    aborted = VerificationReport(
                        candidate_fingerprint=fp, finding_fingerprint=fp,
                        finding_type=ftype, target=red_url, parameter=f"{spec.spec_id}:{actor}",
                        method=method, strategy="authz_intelligence_v1",
                        outcome=VerificationOutcome.INCONCLUSIVE, request_count=req_count,
                        reason=f"comparison exchange incomplete: {atk_msg}", cwe_id=cwe, severity="HIGH",
                    )
                    break
                last_status = atk_resp.status_code
                if _is_spa_shell(atk_resp.body or ""):
                    aborted = VerificationReport(
                        candidate_fingerprint=fp, finding_fingerprint=fp,
                        finding_type=ftype, target=red_url, parameter=f"{spec.spec_id}:{actor}",
                        method=method, strategy="authz_intelligence_v1",
                        outcome=VerificationOutcome.INCONCLUSIVE, request_count=req_count,
                        reason="SPA shell returned on comparison request", cwe_id=cwe, severity="HIGH",
                    )
                    break

                ret_id, ret_owner, fields = _extract_object_evidence(atk_resp.body or "", spec.evidence_rules)
                last_ret_id, last_ret_owner, last_fields = ret_id, ret_owner, fields
                same_id = bool(owner_id_val and ret_id and ret_id == owner_id_val)
                same_owner = bool(owner_meta_val and ret_owner and ret_owner == owner_meta_val)
                marker_match = any(f.startswith("marker:") for f in fields)
                object_proof = atk_resp.status_code == 200 and (marker_match or (same_id and (same_owner or not spec.evidence_rules.json_owner_path)))

                if object_proof:
                    leaked_rounds += 1
                    round_digests.append(hashlib.sha256(f"{actor}:{ret_id}:{ret_owner}:{fields}".encode("utf-8")).hexdigest())
                elif atk_resp.status_code in (401, 403, 404):
                    denied_rounds += 1

            if aborted is not None:
                comparisons.append(AuthzComparisonRecord(
                    spec.spec_id, actor, spec.owner_identity, spec.resource_id,
                    "DENY", last_status, last_ret_id, last_ret_owner, last_fields, None,
                    AuthzClassification.INCONCLUSIVE_ACCESS, aborted.outcome, aborted.reason,
                ))
                reports.append(aborted)
                continue

            if leaked_rounds == self.verification_rounds:
                proof_sha = hashlib.sha256("|".join(round_digests).encode("utf-8")).hexdigest()
                reason = (
                    f"VERIFIED {ftype}: {actor} accessed {spec.owner_identity} resource "
                    f"(id={last_ret_id or spec.resource_id}, owner={last_ret_owner or 'matched-marker'}) "
                    f"across {leaked_rounds}/{self.verification_rounds} rounds."
                )
                comparisons.append(AuthzComparisonRecord(
                    spec.spec_id, actor, spec.owner_identity, spec.resource_id,
                    "DENY", last_status, last_ret_id, last_ret_owner, last_fields,
                    proof_sha, fail_class, VerificationOutcome.VERIFIED, reason,
                ))
                reports.append(VerificationReport(
                    candidate_fingerprint=fp, finding_fingerprint=fp,
                    finding_type=ftype, target=red_url, parameter=f"{spec.spec_id}:{actor}",
                    method=method, strategy="authz_intelligence_v1",
                    outcome=VerificationOutcome.VERIFIED, is_deterministic_proof=True,
                    proof_sha256=proof_sha, request_count=req_count, rounds_completed=leaked_rounds,
                    reason=reason, cwe_id=cwe, severity="HIGH",
                    remediation="Enforce server-side object ownership and role authorization against the authenticated principal.",
                    evidence_summaries=(
                        f"spec_id={spec.spec_id}",
                        f"actor={actor}",
                        f"owner={spec.owner_identity}",
                        f"returned_id={last_ret_id or ''}",
                        f"returned_owner={last_ret_owner or ''}",
                    ),
                ))
            elif denied_rounds == self.verification_rounds:
                reason = f"access properly denied to {actor} across {denied_rounds}/{self.verification_rounds} rounds"
                comparisons.append(AuthzComparisonRecord(
                    spec.spec_id, actor, spec.owner_identity, spec.resource_id,
                    "DENY", last_status, last_ret_id, last_ret_owner, (),
                    None, AuthzClassification.PROPERLY_DENIED, VerificationOutcome.REJECTED, reason,
                ))
                reports.append(VerificationReport(
                    candidate_fingerprint=fp, finding_fingerprint=fp,
                    finding_type=ftype, target=red_url, parameter=f"{spec.spec_id}:{actor}",
                    method=method, strategy="authz_intelligence_v1",
                    outcome=VerificationOutcome.REJECTED, request_count=req_count, rounds_completed=denied_rounds,
                    reason=reason, cwe_id=cwe, severity="HIGH",
                ))
            else:
                reason = "authorization comparison did not produce consistent object-level proof or denial"
                comparisons.append(AuthzComparisonRecord(
                    spec.spec_id, actor, spec.owner_identity, spec.resource_id,
                    "DENY", last_status, last_ret_id, last_ret_owner, last_fields,
                    None, AuthzClassification.INCONCLUSIVE_ACCESS, VerificationOutcome.INCONCLUSIVE, reason,
                ))
                reports.append(VerificationReport(
                    candidate_fingerprint=fp, finding_fingerprint=fp,
                    finding_type=ftype, target=red_url, parameter=f"{spec.spec_id}:{actor}",
                    method=method, strategy="authz_intelligence_v1",
                    outcome=VerificationOutcome.INCONCLUSIVE, request_count=req_count,
                    reason=reason, cwe_id=cwe, severity="HIGH",
                ))
        return comparisons, reports
