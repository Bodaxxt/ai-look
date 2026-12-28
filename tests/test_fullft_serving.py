"""FullFT explainer is explicit opt-in; default chain unchanged."""
from llm_serving import (FULLFT_PROFILE, FullFTServingConfig,
                         build_explainer_chain, fullft_readiness, serving_status)

def test_fullft_not_configured_by_default():
    cfg = FullFTServingConfig.from_env({})
    assert cfg.enabled is False
    r = fullft_readiness(cfg, environ={}, probe=False)
    assert r["ready"] is False and r["reason"] == "not_configured_opt_in"
    status = serving_status({"AI_LOOK_QLORA_SPACE_ENABLED": "0"}, probe=False)
    assert status["chain"][0] == "qlora-qwen25-1.5b"
    assert status["fullft"]["config"]["enabled"] is False

def test_fullft_opt_in_places_first_and_skips_honestly():
    env = {"AI_LOOK_FULLFT_BASE_URL": "http://127.0.0.1:9/v1",
           "AI_LOOK_QLORA_SPACE_ENABLED": "0"}
    chain = build_explainer_chain(environ=env, probe_adapter=True)
    first = chain.status()["providers"][0]
    assert first["name"] == FULLFT_PROFILE
    assert first["usable"] is False
    assert first["skip_reason"].startswith("fullft_absent:")
    status = serving_status(env, probe=False)
    assert status["chain"][0] == FULLFT_PROFILE
