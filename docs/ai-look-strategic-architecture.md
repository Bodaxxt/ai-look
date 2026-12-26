# AI Look — Strategic Autonomous Security Intelligence Architecture (Phases 21–25)

**Date:** 2026-12-26  
**Baseline:** `main` at `3c43688d4fc5c7de8a0268e5b3496bff877ea914` (Phases 0–20 merged)  
**Core Invariant:** *Autonomy can discover and reason. Deterministic evidence decides what is true.*

---

## 1. Unified Architecture (One Engine, Zero Competing Databases)

All five strategic capabilities extend AI Look's existing SQLite + `AssessmentOrchestrator` + `FindingsPipeline` architecture. No PostgreSQL, Redis, Kafka, Neo4j, or second assessment engine is introduced.

```mermaid
flowchart TD
    M["Phase 21: MissionController (Persistent DAG + CAS Leases + Checkpoints)"]
    UI["MissionDashboardReadModel (Section 10 UI Contract)"]
    B["Phase 22: GovernedTrafficRecorder + ApplicationStateGraph (Passive HAR/Playwright)"]
    A["Phase 23: DeclarativeAuthzSpec + AuthzIntelligenceVerifier (Multi-Identity)"]
    AI["Phase 24: MultiAgentOrchestrator (7 Specialist Roles + Independent Critic)"]
    EV["Phase 25: BenchmarkPlatform (ailook-eval-v1, Modes A-E, 14 Metrics)"]
    TR["ToolRegistry (25+ governed tools) + ApprovalGate"]
    RE["ScopeEngine -> BudgetManager -> Canonical RequestEngine"]
    V["Deterministic Verifiers (SQLi / XSS / CMDi / Exposure / Authz / API)"]
    CORE["Core FindingsPipeline (Authoritative Lifecycle + JSON/CSV/SARIF)"]

    B -->|"Normalized assets & exploration tasks"| M
    AI -->|"Advisory hypotheses & priority hints (policy-checked)"| M
    M --> TR
    A --> TR
    TR --> RE
    RE --> V
    V -->|"Deterministic proof only"| CORE
    M --> UI
    CORE --> UI
    CORE --> EV
```

## 2. Authority & Security Boundaries

| Component | Authority |
|---|---|
| `Core` `FindingsPipeline` | Authoritative confirmed `Finding` identity, lifecycle, deduplication, AI eligibility |
| `ScopeEngine` / `ScopeAuthorizationPolicy` | Authoritative pre-network target & method authorization |
| `RequestEngine` | Authoritative HTTP transport, DNS validation, IP pinning, strict TLS, redirect checks |
| `BudgetManager` | Authoritative atomic per-scan / per-origin request accounting |
| `ToolRegistry` / `ApprovalGate` | Authoritative capability allowlist, role permission, schema, and operator approval gates |
| Deterministic Verifiers | Sole authority to emit `VERIFIED` / `CONFIRMED` proof |
| AI Specialist Agents & Critic | Advisory only (`authoritative_security_decision=False` enforced in code) |

## 3. Clean-Room Reference Policy

Architectural concepts from public documentation (e.g., ARTEX's dual asset/exploration graph and crash-safe task leasing) are implemented independently in Python over SQLite. Zero source code or prompt text is copied from AGPL-3.0 repositories (`ARTEX`, `Shannon`, PentAGI Cloud SDK).

## 4. Operator UI Read-Model Design (Section 10)

Defined in `adapters/adapter2/mission_view.py` (`MissionDashboardReadModel`):
- Exposes mission overview, live task DAG, asset summary, coverage honesty (`untested_families` explicitly listed even when `status=COMPLETED`), worker activity, model routing/cost, waiting approvals (`WAITING_APPROVAL` never counted as completed), confirmed `Finding`s separated from `DetectionCandidate`s, identities, and recovery history.
- Future web dashboard implementation consumes this stable JSON contract without embedding security logic in the frontend.
