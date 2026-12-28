"""AI Control Center presets: real runtime state, honest component rows."""
from __future__ import annotations

from pathlib import Path

import httpx
import pytest

from api.app import create_app

CSRF = {"X-AILook-Client": "web-console"}
EXPECTED_COMPONENTS = {
    "deterministic_verifier", "rules_planner", "ml_triage", "rag",
    "authoritative_lookup", "knowledge_updater", "qlora", "groq",
    "deterministic_report", "single_llm", "multi_agent", "critic",
    "fp_model_shipped", "fp_model_new", "licensing",
}


@pytest.fixture()
async def client(tmp_path: Path):
    app = create_app(db_path=str(tmp_path / "cc.db"), serve_frontend=False,
                     allow_test_host=True)
    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport,
                                     base_url="http://127.0.0.1:8420") as c:
            c.app = app  # type: ignore[attr-defined]
            yield c


async def test_control_center_shape_and_honest_states(client):
    r = await client.get("/api/v1/ai/control-center")
    assert r.status_code == 200
    body = r.json()
    assert body["active_preset"] == "fastest"  # pre-preset behaviour preserved
    assert [p["preset"] for p in body["presets"]] == [
        "fastest", "balanced", "highest_accuracy"]
    assert body["config"]["lookup_mode"] == "cache"
    assert body["config"]["report"]["use_llm"] is False
    assert body["config"]["multi_agent_enabled"] is False
    comps = {c["id"]: c for c in body["components"]}
    assert set(comps) == EXPECTED_COMPONENTS
    for c in comps.values():
        assert c["state"] in {"default", "optional", "experimental",
                              "disabled", "unavailable"}
        assert isinstance(c["enabled"], bool) and c["health"] and c["detail"]
    # Experimental paths are never silently on.
    assert comps["multi_agent"]["state"] == "experimental"
    assert comps["multi_agent"]["enabled"] is False
    assert "36/40" in comps["multi_agent"]["evidence"]
    assert comps["critic"]["state"] == "experimental"
    assert comps["critic"]["enabled"] is False
    assert any("AI_LOOK_CRITIC_ENABLED" in s
               for s in comps["critic"]["enable_steps"])
    assert comps["fp_model_new"]["enabled"] is False
    assert comps["fp_model_new"]["health"] == "not_shipped"
    assert comps["licensing"]["health"] in {
        "pending_team_decision", "ready"}
    # No secret material anywhere in the payload.
    assert "api_key\"" not in r.text and "Bearer" not in r.text


async def test_apply_preset_mutates_lookup_and_report_defaults(client):
    service = client.app.state.service
    r = await client.post("/api/v1/ai/preset",
                          json={"preset": "highest_accuracy"}, headers=CSRF)
    assert r.status_code == 200
    body = r.json()
    assert body["active_preset"] == "highest_accuracy"
    assert body["config"]["lookup_mode"] == "network"
    assert body["config"]["report"]["use_llm"] is True
    assert body["config"]["report"]["chain"] == [
        "qlora-qwen25-1.5b", "qlora-space", "groq-qwen", "deterministic"]
    # Really mutated, including the knowledge service offline flag.
    assert service.enricher().options.lookup_mode == "network"
    assert service.enricher().knowledge.offline is False
    comps = {c["id"]: c for c in body["components"]}
    assert comps["multi_agent"]["enabled"] is False
    assert comps["critic"]["enabled"] is False

    r = await client.post("/api/v1/ai/preset",
                          json={"preset": "balanced"}, headers=CSRF)
    assert r.json()["config"]["lookup_mode"] == "cache"
    assert service.enricher().knowledge.offline is True

    r = await client.post("/api/v1/ai/preset",
                          json={"preset": "turbo"}, headers=CSRF)
    assert r.status_code == 422


async def test_report_preset_overrides_and_returns_provenance(client):
    # Explicit preset overrides a contradictory use_llm=true.
    r = await client.post("/api/v1/reports/generate", headers=CSRF, json={
        "project_id": "no-such-project", "preset": "fastest",
        "use_llm": True, "llm_profile": "groq-qwen",
    })
    assert r.status_code == 200
    body = r.json()
    assert body["preset"] == "fastest"
    assert body["preset_applied"] == "fastest"
    assert body["llm_used"] is False
    assert body["preset_config"]["use_llm"] is False
    assert body["preset_config"]["lookup_mode"] == "cache"
    assert body["provenance"]["provider"] == "deterministic"
    assert body["provenance"]["preset"] == "fastest"
    assert body["provenance"]["batch_size"] == 8
    assert "dropped" in body["citation_filter"]
    assert body["latency_ms"] is not None

    # Unspecified use_llm follows the active preset defaults (balanced:
    # chain attempted, falls back honestly with no key/endpoint here).
    await client.post("/api/v1/ai/preset", json={"preset": "balanced"},
                      headers=CSRF)
    r = await client.post("/api/v1/reports/generate", headers=CSRF, json={
        "project_id": "no-such-project",
    })
    body = r.json()
    assert body["preset"] == "balanced"
    assert body["preset_applied"] is None
    assert body["preset_config"]["use_llm"] is True
    assert body["provenance"]["attempts"], "chain attempts must be recorded"
    providers = [a["provider"] for a in body["provenance"]["attempts"]]
    assert providers[0] == "qlora-qwen25-1.5b"
