from __future__ import annotations

import json
import sqlite3
from contextlib import closing
import threading

import pytest

from adapters.adapter2.budget import BudgetManager
from adapters.adapter2.context import create_context
from adapters.adapter2.crawler import BoundedCrawler, CrawlLimits
from adapters.adapter2.orchestrator import AssessmentOrchestrator
from adapters.adapter2.request import RequestConfig, RequestEngine
from adapters.adapter2.scope import ScopeEngine
from adapters.adapter2.xss import XSSDetector
from config import load_settings
from core_engine import (
    DatabaseManager,
    Finding,
    FindingStatus,
    FindingsPipeline,
    ObservationStatus,
    RiskScoringEngine,
    Severity,
)
from lab import run_benchmark, start_lab, stop_lab
from main import build_parser, cli
from reporting.reporter import Reporter
from scanner import AuthorizationError, ScanOptions, run_scan
from tests.local_vulnerable_app import close_server, start_server


def _finding() -> Finding:
    finding = Finding(
        type="SQL_INJECTION",
        target="http://127.0.0.1/sqli",
        parameter="id",
        method="GET",
        severity=Severity.HIGH,
        confidence=0.9,
        cvss_score=8.6,
        status=FindingStatus.CONFIRMED,
        observation_status=ObservationStatus.PRESENT,
        fingerprint="priority-round-trip",
        evidence=["controlled evidence"],
        source="test",
    )
    return RiskScoringEngine().calculate_risk(finding)


@pytest.mark.asyncio
async def test_priority_persists_and_migrates_existing_database(tmp_path):
    db_path = tmp_path / "old.sqlite"
    with closing(sqlite3.connect(db_path)) as connection, connection:
        connection.execute(
            "CREATE TABLE scan_findings (id INTEGER PRIMARY KEY, scan_id TEXT, finding_id TEXT)"
        )
    manager = DatabaseManager(str(db_path))
    await manager.connect()
    try:
        async with manager.conn.execute("PRAGMA table_info(scan_findings)") as cursor:
            columns = {row[1] async for row in cursor}
        assert {"priority_score", "priority_reasons"} <= columns
        finding = _finding()
        await manager.save_scan(
            "project", "scan-1", "2026-12-25T00:00:00Z", [finding]
        )
        loaded = await manager.get_active_findings("project")
        assert len(loaded) == 1
        assert loaded[0].priority_score == finding.priority_score
        assert loaded[0].priority_reasons == finding.priority_reasons
    finally:
        await manager.close()


def test_browser_sandbox_config_reaches_orchestrator_and_verifier(tmp_path):
    config_path = tmp_path / "config.yaml"
    config_path.write_text(
        """
database:
  path: data/test.db
ai:
  enabled: false
scan:
  browser_disable_sandbox_for_dev: true
""",
        encoding="utf-8",
    )
    settings = load_settings(config_path)
    pipeline = FindingsPipeline.from_settings(settings)
    budget = BudgetManager(10)
    scope = ScopeEngine(
        allowed_hosts={"127.0.0.1"},
        allowed_schemes={"http"},
        allowed_ports={80},
        allowed_methods={"GET"},
    )
    engine = RequestEngine(scope, config=RequestConfig(allow_private_ips=True))
    context = create_context(
        project_id="p",
        scan_id="s",
        scan_date="2026-12-25T00:00:00Z",
        target_url="http://127.0.0.1/",
        scope=scope,
        request_engine=engine,
        budget_manager=budget,
        browser_disable_sandbox_for_dev=settings.scan.browser_disable_sandbox_for_dev,
    )
    orchestrator = AssessmentOrchestrator(context, pipeline, Reporter())
    detector = XSSDetector(
        engine, scope, budget_manager=budget, scan_id="s"
    )
    verifier = orchestrator._make_xss_verifier(detector)
    assert pipeline.browser_disable_sandbox_for_dev is True
    assert orchestrator.browser_disable_sandbox_for_dev is True
    assert verifier._disable_sandbox_for_dev is True


@pytest.mark.asyncio
async def test_scan_requires_explicit_authorization_and_scope():
    with pytest.raises(AuthorizationError):
        await run_scan(ScanOptions(target_url="http://127.0.0.1/", authorized=False))
    with pytest.raises(AuthorizationError):
        await run_scan(
            ScanOptions(
                target_url="http://127.0.0.1/",
                authorized=True,
                allowed_hosts=["example.test"],
            )
        )


def test_cli_parser_requires_scan_target_and_exposes_authorized_flag():
    args = build_parser().parse_args(
        ["scan", "http://127.0.0.1/lab", "--authorized", "--allow-private-ips"]
    )
    assert args.command == "scan"
    assert args.authorized is True
    assert args.allow_private_ips is True
    assert cli(["scan", "http://127.0.0.1/lab"]) == 2


@pytest.mark.asyncio
async def test_crawler_is_same_origin_bounded_and_discovers_forms():
    server, thread, target, db_path = start_lab()
    host, port = server.server_address
    scope = ScopeEngine(
        allowed_hosts={host},
        allowed_schemes={"http"},
        allowed_ports={port},
        allowed_methods={"GET", "POST"},
    )
    engine = RequestEngine(scope, config=RequestConfig(allow_private_ips=True))
    budget = BudgetManager(20)
    crawler = BoundedCrawler(
        engine,
        scope,
        budget_manager=budget,
        scan_id="crawl-test",
        limits=CrawlLimits(max_pages=3, max_depth=1, max_seconds=10),
    )
    try:
        result = await crawler.crawl(target)
    finally:
        await engine.aclose()
        stop_lab(server, thread, db_path)
    assert len(result.pages) <= 3
    assert all("outside.invalid" not in page for page in result.pages)
    assert any(item.method == "POST" and item.parameters == {"q": "fixture"} for item in result.inputs)
    assert any("cross-origin" in item["reason"] for item in result.skipped)
    assert budget.used("crawl-test", target) == result.request_count


@pytest.mark.asyncio
async def test_benchmark_reports_metrics_and_safe_twins_not_confirmed(tmp_path):
    pipeline = FindingsPipeline(
        db_name=str(tmp_path / "benchmark.sqlite"), enable_ai=False
    )
    try:
        metrics = await run_benchmark(pipeline=pipeline)
    finally:
        await pipeline.close()
    assert metrics["pages_crawled"] >= 5
    assert metrics["inputs_discovered"] >= 5
    assert metrics["request_count"] > metrics["pages_crawled"]
    assert metrics["coverage_records"] > 0
    confirmed_paths = {item[1] for item in metrics["confirmed"]}
    assert "/sqli/safe" not in confirmed_paths
    assert "/xss/safe" not in confirmed_paths
    # SQLi is deterministic in both environments. XSS confirmation depends on
    # a launchable Chromium sandbox; when blocked, recall must say so honestly.
    assert ("SQL_INJECTION", "/sqli/vulnerable", "id") in metrics["confirmed"]
    assert metrics["precision"] == 1.0
    assert metrics["recall"] in {0.5, 1.0}
    if metrics["recall"] == 0.5:
        assert "BLOCKED" in metrics["xss_outcomes"]


@pytest.mark.asyncio
async def test_scan_writes_json_and_csv_reports(tmp_path):
    server = start_server()
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    host, port = server.server_address
    pipeline = FindingsPipeline(
        db_name=str(tmp_path / "scan.sqlite"), enable_ai=False
    )
    json_path = tmp_path / "report.json"
    csv_path = tmp_path / "report.csv"
    try:
        result = await run_scan(
            ScanOptions(
                target_url=f"http://{host}:{port}/lab",
                authorized=True,
                allowed_hosts=[host],
                max_pages=8,
                max_depth=1,
                max_requests=200,
                max_seconds=90,
                allow_private_ips=True,
            ),
            pipeline=pipeline,
            json_path=str(json_path),
            csv_path=str(csv_path),
        )
    finally:
        await pipeline.close()
        close_server(server, thread)
    payload = json.loads(json_path.read_text(encoding="utf-8"))
    assert payload["scan_id"] == result.report["scan_id"]
    assert payload["request_count"] > 0
    assert payload["coverage_records"]
    assert "priority_score" in csv_path.read_text(encoding="utf-8").splitlines()[0]
