"""Serving integration tests: QLoRA adapter -> Groq -> deterministic chain.

A real local HTTP fake server implements the OpenAI-compatible contract
(GET /v1/models, POST /v1/chat/completions) so present/absent/failure
paths are exercised over actual HTTP, not only in-process mocks.
"""
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from llm_providers import resolve_profile
from llm_report import MockLLMTransport, deterministic_report
from llm_serving import (
    AdapterServingConfig,
    CircuitBreaker,
    ExplainerChain,
    ProviderSlot,
    adapter_readiness,
    build_explainer_chain,
    serving_status,
)
from llm_report import OpenAICompatibleLLM

FINDINGS = [{
    "id": "f1", "title": "SQL injection", "status": "CONFIRMED",
    "severity": "HIGH", "cwe_id": "CWE-89", "cvss_score": 8.6,
    "target": "https://example.test/search?q=1",
    "evidence": ["error-based response difference"],
    "remediation": "Use parameterized queries.",
}]
RAG = [{"citation_id": "cwe-89-sqli#0", "title": "CWE-89", "source": "cwe",
        "url": "", "text": "parameterize", "injection_flags": []}]


def _valid_report_dict():
    report = deterministic_report(
        findings=FINDINGS, rag_results=RAG, language="en"
    ).model_dump(mode="json")
    report["technical_summary"] = "Explained by the serving model."
    return report


class _FakeAdapterServer:
    """OpenAI-compatible fake; behaviour switched per test."""

    def __init__(self, *, model_id="ai-look-qlora-qwen2.5-1.5b",
                 content=None, status=200):
        self.model_id = model_id
        self.content = content
        self.status = status
        self.requests = []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):  # keep test output clean
                pass

            def _send(self, code, payload):
                body = json.dumps(payload).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self):
                outer.requests.append(("GET", self.path))
                if self.path.endswith("/models"):
                    self._send(200, {"data": [{"id": outer.model_id}]})
                else:
                    self._send(404, {"error": "not found"})

            def do_POST(self):
                length = int(self.headers.get("Content-Length") or 0)
                payload = json.loads(self.rfile.read(length) or b"{}")
                outer.requests.append(("POST", self.path, payload))
                if outer.status != 200:
                    self._send(outer.status, {"error": "boom"})
                    return
                content = outer.content
                if content is None:
                    content = json.dumps(_valid_report_dict())
                self._send(200, {"choices": [{"message": {"content": content}}]})

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.base_url = f"http://127.0.0.1:{self.server.server_address[1]}/v1"

    def close(self):
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture
def fake_server():
    servers = []

    def make(**kwargs):
        srv = _FakeAdapterServer(**kwargs)
        servers.append(srv)
        return srv

    yield make
    for srv in servers:
        srv.close()


def _env(base_url=None, **extra):
    env = {"GROQ_API_KEY": "test-only", "AI_LOOK_QLORA_SPACE_ENABLED": "0"}
    if base_url:
        env["AI_LOOK_QLORA_BASE_URL"] = base_url
    env.update(extra)
    return env


def test_adapter_present_over_real_http_is_used_first(fake_server):
    srv = fake_server()
    chain = build_explainer_chain(environ=_env(srv.base_url))
    assert chain.status()["providers"][0]["usable"] is True
    result = chain.generate(findings=FINDINGS, rag_results=RAG)
    assert result["llm_used"] is True
    assert result["generator"] == "llm:ai-look-qlora-qwen2.5-1.5b"
    assert result["provenance"]["provider"] == "qlora-qwen25-1.5b"
    assert result["provenance"]["fallback_reason"] is None
    assert result["latency_ms"] >= 0
    assert result["report"]["finding_summaries"][0]["status"] == "CONFIRMED"
    assert [r[0] for r in srv.requests] == ["GET", "POST"]  # probe + generate


def test_adapter_absent_skips_to_groq_with_reason():
    groq_transport = MockLLMTransport(_valid_report_dict())
    chain = build_explainer_chain(
        environ=_env(), transports={"groq-qwen": groq_transport}
    )
    status = chain.status()
    assert status["providers"][0]["usable"] is False
    assert status["providers"][0]["skip_reason"] == "adapter_absent:not_configured"
    result = chain.generate(findings=FINDINGS, rag_results=RAG)
    assert result["llm_used"] is True
    assert result["provenance"]["provider"] == "groq-qwen"
    assert "adapter_absent:not_configured" in result["fallback_reason"]
    assert len(groq_transport.calls) == 1


def test_adapter_weights_missing_is_absent_not_probed(tmp_path):
    cfg = AdapterServingConfig(
        base_url="http://127.0.0.1:9/v1", adapter_path=str(tmp_path / "nope"),
        enabled=True,
    )
    readiness = adapter_readiness(cfg)
    assert readiness["adapter_present"] is False
    assert readiness["ready"] is False
    assert readiness["reason"] == "adapter_weights_missing"
    assert readiness["adapter_weights_present"] is False


def test_adapter_weights_present_but_model_not_served(fake_server, tmp_path):
    (tmp_path / "adapter_config.json").write_text("{}")
    (tmp_path / "adapter_model.safetensors").write_bytes(b"x" * 16)
    srv = fake_server(model_id="some-other-model")
    cfg = AdapterServingConfig(
        base_url=srv.base_url, adapter_path=str(tmp_path), enabled=True
    )
    readiness = adapter_readiness(cfg)
    assert readiness["adapter_weights_present"] is True
    assert readiness["endpoint_reachable"] is True
    assert readiness["model_served"] is False
    assert readiness["adapter_present"] is False
    assert readiness["reason"] == "model_not_served"


def test_adapter_http_failure_falls_back_to_groq(fake_server):
    srv = fake_server(status=500)
    groq_transport = MockLLMTransport(_valid_report_dict())
    chain = build_explainer_chain(
        environ=_env(srv.base_url), transports={"groq-qwen": groq_transport}
    )
    result = chain.generate(findings=FINDINGS, rag_results=RAG)
    assert result["llm_used"] is True
    assert result["provenance"]["provider"] == "groq-qwen"
    assert result["provenance"]["attempts"][0]["outcome"] == "failed"
    assert "qlora-qwen25-1.5b:" in result["fallback_reason"]


def test_adapter_invalid_json_falls_back_to_groq(fake_server):
    srv = fake_server(content="this is not json {")
    groq_transport = MockLLMTransport(_valid_report_dict())
    chain = build_explainer_chain(
        environ=_env(srv.base_url), transports={"groq-qwen": groq_transport}
    )
    result = chain.generate(findings=FINDINGS, rag_results=RAG)
    assert result["provenance"]["provider"] == "groq-qwen"
    assert "invalid_json" in result["fallback_reason"]


def test_adapter_authority_violation_rejected_then_groq(fake_server):
    bad = _valid_report_dict()
    bad["finding_summaries"][0]["status"] = "OPEN"  # downgrade CONFIRMED
    bad["finding_summaries"][0]["citations"] = ["invented-citation"]
    srv = fake_server(content=json.dumps(bad))
    groq_transport = MockLLMTransport(_valid_report_dict())
    chain = build_explainer_chain(
        environ=_env(srv.base_url), transports={"groq-qwen": groq_transport}
    )
    result = chain.generate(findings=FINDINGS, rag_results=RAG)
    assert result["provenance"]["provider"] == "groq-qwen"
    assert "status_changed" in result["fallback_reason"]
    assert result["report"]["finding_summaries"][0]["status"] == "CONFIRMED"


def test_all_providers_fail_lands_on_deterministic_with_provenance(fake_server):
    srv = fake_server(content="not json")
    bad_groq = MockLLMTransport({"bogus": True})
    chain = build_explainer_chain(
        environ=_env(srv.base_url), transports={"groq-qwen": bad_groq}
    )
    result = chain.generate(findings=FINDINGS, rag_results=RAG)
    assert result["llm_used"] is False
    assert result["generator"] == "deterministic-template-fallback"
    assert result["provenance"]["provider"] == "deterministic"
    assert "qlora-qwen25-1.5b:" in result["fallback_reason"]
    assert "groq-qwen:" in result["fallback_reason"]
    assert result["report"]["finding_summaries"][0]["status"] == "CONFIRMED"


def test_no_groq_key_and_no_adapter_is_deterministic():
    chain = build_explainer_chain(environ={"AI_LOOK_QLORA_SPACE_ENABLED": "0"})
    result = chain.generate(findings=FINDINGS, rag_results=RAG)
    assert result["llm_used"] is False
    assert "adapter_absent:not_configured" in result["fallback_reason"]
    assert "groq-qwen:api_key_missing" in result["fallback_reason"]


def test_circuit_breaker_opens_and_half_open_recovers():
    now = [100.0]
    breaker = CircuitBreaker(failure_threshold=2, cooldown_seconds=30.0,
                             clock=lambda: now[0])
    failing = OpenAICompatibleLLM(
        enabled=True, provider="qlora-qwen25-1.5b", model="m",
        transport=lambda payload: {"choices": [{"message": {"content": "x"}}]},
    )
    chain = ExplainerChain([ProviderSlot("qlora-qwen25-1.5b", failing,
                                         breaker=breaker)])
    chain.generate(findings=FINDINGS, rag_results=RAG)
    chain.generate(findings=FINDINGS, rag_results=RAG)
    assert breaker.snapshot()["state"] == "open"
    third = chain.generate(findings=FINDINGS, rag_results=RAG)
    assert third["provenance"]["attempts"][0]["reason"] == "circuit_open"
    now[0] += 31.0
    assert breaker.allow() is True  # half-open probe
    breaker.record_success()
    assert breaker.snapshot()["state"] == "closed"
    assert breaker.snapshot()["consecutive_failures"] == 0


def test_env_config_and_profile_resolution_are_secret_free():
    env = _env("http://127.0.0.1:8001/v1/", AI_LOOK_QLORA_MODEL="custom-model",
               AI_LOOK_QLORA_TIMEOUT_SECONDS="12")
    profile = resolve_profile("qlora-qwen25-1.5b", env)
    assert profile.enabled is True
    assert profile.base_url == "http://127.0.0.1:8001/v1"
    assert profile.model == "custom-model"
    assert profile.timeout_seconds == 12.0
    assert "test-only" not in json.dumps(profile.public_dict())
    # Without env the profile stays disabled: no production claim.
    assert resolve_profile("qlora-qwen25-1.5b", {}).enabled is False
    status = serving_status({}, probe=False)
    assert status["qlora"]["adapter_present"] is False
    assert "no adapter weights served" in status["production_claim"]
    assert "test-only" not in json.dumps(serving_status(_env(), probe=False))
