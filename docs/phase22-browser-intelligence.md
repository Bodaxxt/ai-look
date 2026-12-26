# Phase 22 — Deep Browser & Application Intelligence

**Module:** `adapters/adapter2/app_intelligence.py`  
**Tests:** `tests/test_phase22_browser_app_intelligence.py`

## Capabilities Implemented
- **Strictly Passive `GovernedTrafficRecorder`:** Parses HAR archives and Playwright network/navigation events with zero active network requests. Immediately scrubs and registers raw cookies, `Authorization`/auth headers, tokens, query values (retaining parameter names only), and sensitive form/JSON values before persistence.
- **`ApplicationStateGraph` (SQLite `app_graph_nodes` / `app_graph_edges`):** Links `PAGE`, `FORM`, `API_ENDPOINT`, `API_OPERATION_GROUP` (`{id}` normalization for numeric/UUID/hex segments), `AUTH_SESSION`, `IDENTITY_ROLE`, `RESOURCE`, and `PARAMETER` nodes; classifies visibility (`PUBLIC`, `AUTHENTICATED`, `ROLE_SPECIFIC`, `SESSION_SPECIFIC`); syncs authorized assets into `AssetInventory` with deduplication.
- **`DiscoveryIntelligenceAnalyzer`:** Identifies orphan routes, SPA shell fallback routes, parameterized APIs, role-specific APIs, and uncovered query parameters, emitting prioritized `ExplorationTaskDraft`s for `MissionController` without claiming passive observations prove vulnerabilities.
