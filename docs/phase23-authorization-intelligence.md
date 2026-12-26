# Phase 23 — Multi-Identity Authorization Intelligence

**Module:** `adapters/adapter2/authz_intelligence.py`  
**Integrated into:** `pipeline_runner.py` (`authz.matrix`), `retest.py` (`build_default_retest_runners`), `MissionController`  
**Tests:** `tests/test_phase23_multi_identity_authz.py`

## Capabilities Implemented
- **`DeclarativeAuthzSpec` & `AuthzEvidenceExtractionRule` (Pydantic `extra="forbid"`):** Captures endpoint identity, owner, roles, policy kind (`OWNER_ONLY`, `ROLE_RESTRICTED`, `AUTHENTICATED_ANY`, `PUBLIC_READ_AUTH_WRITE`, `UNKNOWN_POLICY`), synthetic markers, JSON ID/owner extraction paths, and negative-control URLs.
- **Anti-Status-Only Invariant:** `UNKNOWN_POLICY` or specs lacking deterministic markers and JSON ID/owner rules return `INCONCLUSIVE` / `MISSING_PREREQUISITES` and never create Findings. HTTP 200 SPA HTML fallback shells are also rejected as `INCONCLUSIVE`.
- **`AuthzIntelligenceVerifier`:** Executes 2 interleaved rounds via `BaseVulnerabilityAdapter.execute_request()` + `SessionVault.headers_for_request()`, distinguishing `AUTHORIZED_OWNER_ACCESS`, `LEGITIMATE_PUBLIC_ACCESS`, `PROPERLY_DENIED`, `UNAUTHORIZED_CROSS_USER_ACCESS` (`CWE-639`), `ROLE_ESCALATION_BFLA` (`CWE-862`), `ANONYMOUS_UNAUTHORIZED_ACCESS` (`CWE-306`), `INCONCLUSIVE_ACCESS`, and `MISSING_PREREQUISITES`.
- **Retest Integration:** `build_default_retest_runners()` now supports `BROKEN_OBJECT_LEVEL_AUTHORIZATION`, `BROKEN_FUNCTION_LEVEL_AUTHORIZATION`, and `BROKEN_AUTHENTICATION` using the same deterministic verifier (`OPEN -> FIXED` verified).
