# AI Look — Competitive Positioning & Differentiators

**Date:** 2026-12-26  
**Truthfulness Policy:** No unmeasured superiority claims are made over ARTEX, Claude Mythos-class models, or any external platform. External comparisons are marked `UNAVAILABLE` in `BenchmarkRunner` until evaluated under identical lawful conditions.

## Core Differentiator
> **Autonomy can discover and reason. Deterministic evidence decides what is true.**

| Capability | AI Look (Phases 0–25) | Design Trade-off |
|---|---|---|
| Scope & Transport Safety | Fail-closed `ScopeEngine`, DNS pinning, strict TLS, canonical `RequestEngine`, atomic `BudgetManager` | Conservative grammar gates trade raw fuzz volume for zero collateral risk |
| Persistent Autonomous Missions | `MissionController` (SQLite DAG, DFS cycle check, SHA-256 idempotency, 128-bit CAS leases, crash recovery) | Single SQLite stack avoids PG/Redis/Temporal ops overhead |
| Passive App Understanding | `GovernedTrafficRecorder` + `ApplicationStateGraph` (HAR/Playwright, pre-persistence redaction, `{id}` grouping) | Passive observations never assert vulnerabilities |
| Multi-Identity Authz | `DeclarativeAuthzSpec` (`extra="forbid"`) + `AuthzIntelligenceVerifier` (object/owner proof, SPA rejection) | Incomplete specs stay `INCONCLUSIVE` rather than guessing |
| Multi-Model Reasoning | `MultiAgentOrchestrator` (7 specialist roles, distinct Critic model, deterministic policy gate, frontier readiness) | Zero provider lock-in; `authoritative_security_decision=False` enforced in code |
| Competitive Measurement | `ailook-eval-v1` dataset, Modes A–E, 14 denominator-documented metrics, `N >= 3` trial repeatability | External platforms (`ARTEX`, restricted Mythos-class) report `UNAVAILABLE` until lawfully runnable |
| License Hygiene | Clean-room Python design; MIT/Apache-2.0 tools evaluated (`Nuclei` v3.11.1, `Trivy` 0.77.0) | Zero AGPL-3.0 code copied (`ARTEX`, `Shannon`) |
