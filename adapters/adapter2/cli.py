"""Scope-required CLI entrypoint for authorized Adapter 2 assessments (Phase 17).

Executes the full governed Adapter 2 pipeline:
Scope Authorization -> Asset Discovery -> Planner -> Tool Registry ->
Workers -> RequestEngine -> BudgetManager -> Candidate ->
Deterministic Verification -> Finding -> Retest -> Reporting.
"""
from __future__ import annotations

import argparse
import asyncio
import json
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Optional, Sequence

from adapters.shared.ai.manager import ModelProviderManager, load_ai_config
from adapters.shared.ai.router import ModelRouter
from core_engine import FindingsPipeline
from reporting.reporter import Reporter

from .approvals import ApprovalGate
from .auth_session import IdentityProfile, SessionVault
from .authorization_policy import ScopeAuthorizationPolicy
from .authz_intelligence import load_authz_specs_file
from .budget import BudgetManager
from .context import create_context
from .mission import MissionController, MissionStore
from .mission_view import build_mission_dashboard_snapshot
from .orchestrator import AssessmentOrchestrator
from .pipeline_runner import Adapter2PipelineRunner, build_default_tool_registry
from .request import RequestConfig, RequestEngine
from .retest import RetestEngine, build_default_retest_runners
from .session import AssessmentLedgerStore, AssessmentSession
from .source_hints import SourceHintBundle


def _pipeline_for(args: argparse.Namespace) -> FindingsPipeline:
    from enrichment import EnrichmentOptions, FindingEnricher
    options = EnrichmentOptions(
        enabled=not getattr(args, "no_enrich", False),
        lookup_mode="network" if getattr(args, "enrich_network", False) else "cache",
    )
    return FindingsPipeline(
        db_name=args.db_path, enable_ai=False,
        enricher=FindingEnricher(options),
    )


def load_scope_policy_file(path: str | Path) -> ScopeAuthorizationPolicy:
    """Load an explicit ScopeAuthorizationPolicy from JSON, TOML, or simple YAML."""
    file_path = Path(path)
    if not file_path.is_file():
        raise FileNotFoundError(f"scope file not found: {file_path}")
    data: Dict[str, Any] = load_ai_config(file_path)
    return ScopeAuthorizationPolicy(
        allowed_hosts=data.get("allowed_hosts") or (),
        wildcard_subdomains=data.get("wildcard_subdomains") or (),
        allowed_schemes=data.get("allowed_schemes") or ("https",),
        allowed_ports=data.get("allowed_ports"),
        allowed_path_prefixes=data.get("allowed_path_prefixes") or ("/",),
        allowed_methods=data.get("allowed_methods") or ("GET", "POST"),
        allowed_ips=data.get("allowed_ips"),
        excluded_path_prefixes=data.get("excluded_path_prefixes") or (),
        expires_at=data.get("expires_at"),
        allowed_assessment_types=data.get("allowed_assessment_types"),
        approved_identities=data.get("approved_identities"),
        max_requests_budget=int(data.get("max_requests_budget", 100)),
        max_concurrency=int(data.get("max_concurrency", 3)),
        authorization_reference=data.get("authorization_reference"),
        require_reference_for_external=bool(data.get("require_reference_for_external", True)),
    )


class _SessionEngineWrapper:
    """Thin governed wrapper: delegates every request to the canonical
    RequestEngine (scope/DNS/TLS/budget enforcement unchanged) after merging
    SessionVault headers that are released only for ACTIVE identities whose
    allowed origin matches the request URL and whose scope authorizes it.
    Per-request headers set by an adapter always win (case-insensitive).
    Raw session values are registered for redaction by SessionVault and are
    never logged here."""

    def __init__(self, inner: Any, vault: SessionVault, identity_id: str) -> None:
        self._inner = inner
        self._vault = vault
        self._identity_id = identity_id

    async def send_request(self, method: str = "GET", url: str = "", **kwargs: Any) -> Any:
        session_headers: Dict[str, str] = {}
        try:
            got = await self._vault.headers_for_request(self._identity_id, url, method)
            if got:
                session_headers = got
        except Exception:
            session_headers = {}
        if session_headers:
            merged: Dict[str, str] = dict(kwargs.get("headers") or {})
            existing = {str(k).lower() for k in merged}
            for key, value in session_headers.items():
                if str(key).lower() not in existing:
                    merged[key] = value
            kwargs["headers"] = merged
        return await self._inner.send_request(method=method, url=url, **kwargs)

    async def aclose(self) -> None:
        await self._inner.aclose()


async def _wrap_engine_with_session(
    engine: Any,
    policy: ScopeAuthorizationPolicy,
    target: str,
    session_file: str,
    identity_override: Optional[str] = None,
) -> Any:
    """Load a local session file (JSON: identity_id/role/headers) into a
    SessionVault restricted to the target origin, and wrap the engine."""
    path = Path(session_file)
    if not path.is_file():
        raise FileNotFoundError(f"session file not found: {path}")
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("session file must contain a JSON object")
    identity_id = str(identity_override or data.get("identity_id") or "").strip()
    headers = data.get("headers")
    if not identity_id or not isinstance(headers, dict) or not headers:
        raise ValueError("session file requires identity_id and a non-empty headers object")
    vault = SessionVault(policy, approved_identities=policy.approved_identities)
    profile = IdentityProfile(
        identity_id=identity_id,
        role=str(data.get("role") or "user"),
    )
    await vault.register_session(profile, {str(k): str(v) for k, v in headers.items()}, allowed_origins=(target,))
    return _SessionEngineWrapper(engine, vault, identity_id)


def _parse_seed_params(items: Sequence[str]) -> Dict[str, str]:
    params: Dict[str, str] = {}
    for item in items:
        if "=" in item:
            k, v = item.split("=", 1)
            if k.strip():
                params[k.strip()] = v.strip()
    return params


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


async def _run_assess(args: argparse.Namespace) -> int:
    try:
        policy = load_scope_policy_file(args.scope_file)
    except Exception as exc:
        print(f"[DENY] Invalid or missing scope file: {exc}", file=sys.stderr)
        return 2

    if not policy.is_authorized(args.target, "GET"):
        print(f"[DENY] Target is not authorized by scope policy: {args.target}", file=sys.stderr)
        return 2

    scan_id = args.scan_id or f"scan-{uuid.uuid4().hex[:8]}"
    scan_date = _utc_now()
    budget = BudgetManager(default_max_requests=policy.max_requests_budget)
    engine = RequestEngine(
        policy,
        config=RequestConfig(allow_private_ips=bool(args.allow_private_ips)),
    )
    if getattr(args, "session_file", None):
        try:
            engine = await _wrap_engine_with_session(engine, policy, args.target, args.session_file, args.session_identity)
        except Exception as exc:
            print(f"[DENY] Invalid session file: {exc}", file=sys.stderr)
            await engine.aclose()
            return 2
    pipeline = _pipeline_for(args)
    store = AssessmentLedgerStore(args.db_path)
    reporter = Reporter()
    gate = ApprovalGate()
    for tool_id in args.approve_tool or []:
        gate.grant(scan_id, tool_id, ())

    hint_bundle: Optional[SourceHintBundle] = None
    if args.source_hints:
        hint_bundle = SourceHintBundle.from_sarif_file(args.source_hints)
    authz_specs = load_authz_specs_file(args.authz_specs) if getattr(args, "authz_specs", None) else ()
    ai_mgr: Optional[ModelProviderManager] = None
    ai_router: Optional[ModelRouter] = None
    if getattr(args, "ai_config", None):
        ai_cfg = load_ai_config(args.ai_config)
        ai_mgr = ModelProviderManager()
        await ai_mgr.connect()
        for m in ai_cfg.get("models") or ():
            if isinstance(m, dict) and m.get("model_id"):
                from adapters.shared.ai.models import ProviderCategory, ProviderProtocol
                await ai_mgr.register_model(
                    model_id=str(m["model_id"]),
                    provider_name=str(m.get("provider_name", "custom")),
                    category=ProviderCategory(m.get("category", "OPENAI_COMPATIBLE")),
                    protocol=ProviderProtocol(m.get("protocol", "OPENAI_CHAT")),
                    endpoint=str(m["endpoint"]),
                    model_identifier=str(m["model_identifier"]),
                )
                ok, _ = await ai_mgr.test_connection(str(m["model_id"]))
                if ok and m.get("enabled", True):
                    await ai_mgr.set_enabled(str(m["model_id"]), True)
                    if m.get("default"):
                        await ai_mgr.set_default_model(str(m["model_id"]))
        ai_router = ModelRouter(ai_mgr)

    try:
        ctx = create_context(
            project_id=args.project_id,
            scan_id=scan_id,
            scan_date=scan_date,
            target_url=args.target,
            scope=policy,
            request_engine=engine,
            budget_manager=budget,
        )
        orch = AssessmentOrchestrator(ctx, pipeline, reporter, ledger_store=store)
        seed_params = _parse_seed_params(args.seed_param or [])
        for pname in seed_params:
            orch.asset_inventory.register_parameter(args.target, pname, method="GET")

        if getattr(args, "code_path", None):
            from adapters.adapter1.bridge import ingest_into_orchestrator
            ingest_into_orchestrator(
                orch, args.code_path,
                advisory_db=getattr(args, "advisory_db", None),
            )
        if getattr(args, "llm_profile", None):
            from ai_bridge import register_llm_profiles
            ai_mgr = ModelProviderManager(db_path=args.db_path)
            await ai_mgr.connect()
            await register_llm_profiles(
                ai_mgr, names=(args.llm_profile,), test=True,
                enable_tested=True, default=args.llm_profile,
            )
            ai_router = ModelRouter(ai_mgr)
        runner = Adapter2PipelineRunner(
            orch,
            approval_gate=gate,
            enable_lab_fixtures=bool(args.enable_lab_fixtures),
            model_router=ai_router,
            max_concurrency=policy.max_concurrency,
            seed_parameter_values=seed_params,
            source_hint_bundle=hint_bundle,
            check_exposures=bool(args.check_exposures),
            authz_specs=authz_specs,
        )
        summary = await runner.run(
            max_cycles=max(1, int(args.max_cycles)),
            report_json_path=args.output_json,
        )
        assessment = summary.assessment
        if args.output_csv:
            reporter.export_csv(assessment.findings, args.output_csv)
        if args.output_sarif:
            reporter.export_sarif(
                assessment.findings,
                args.output_sarif,
                candidates_count=len(assessment.candidates),
                coverage_count=len(assessment.coverage_records),
            )
        print(json.dumps({
            "scan_id": scan_id,
            "project_id": args.project_id,
            "assets": len(assessment.assets),
            "findings": len(assessment.findings),
            "candidates": len(assessment.candidates),
            "tools_registered": summary.tool_count,
            "planner_cycles": summary.autonomous_run.cycles_executed,
            "worker_traces": len(summary.autonomous_run.traces),
            "stop_reason": summary.autonomous_run.stop_reason.value,
            "requests_used": summary.requests_used,
            "coverage_outcome": assessment.coverage_outcome.value,
            "ai_models_used": sorted(ai_router.budget.summary().get("model_tokens", {}).keys()) if ai_router else [],
            "ai_tokens_used": ai_router.budget.total_tokens if ai_router else 0,
            "ai_cost_usd": ai_router.budget.total_cost_usd if ai_router else 0.0,
            "enrichment": assessment.enrichment_summary,
            "discovery": assessment.discovery_summary,
        }))
        return 0
    finally:
        if ai_mgr is not None:
            await ai_mgr.close()
        await store.close()
        await pipeline.close()
        await engine.aclose()


async def _run_retest(args: argparse.Namespace) -> int:
    try:
        policy = load_scope_policy_file(args.scope_file)
    except Exception as exc:
        print(f"[DENY] Invalid or missing scope file: {exc}", file=sys.stderr)
        return 2
    if not policy.is_authorized(args.target, "GET"):
        print(f"[DENY] Target is not authorized by scope policy: {args.target}", file=sys.stderr)
        return 2

    scan_id = args.scan_id or f"retest-{uuid.uuid4().hex[:8]}"
    budget = BudgetManager(default_max_requests=policy.max_requests_budget)
    engine = RequestEngine(
        policy,
        config=RequestConfig(allow_private_ips=bool(args.allow_private_ips)),
    )
    if getattr(args, "session_file", None):
        try:
            engine = await _wrap_engine_with_session(engine, policy, args.target, args.session_file, args.session_identity)
        except Exception as exc:
            print(f"[DENY] Invalid session file: {exc}", file=sys.stderr)
            await engine.aclose()
            return 2
    pipeline = _pipeline_for(args)
    reporter = Reporter()
    try:
        runners = build_default_retest_runners(
            engine,
            policy,
            budget_manager=budget,
            scan_id=scan_id,
            enable_lab_fixtures=bool(args.enable_lab_fixtures),
            seed_parameter_values=_parse_seed_params(args.seed_param or []),
        )
        retest = RetestEngine(pipeline)
        result = await retest.retest_project(
            project_id=args.project_id,
            scan_id=scan_id,
            scan_date=_utc_now(),
            runners=runners,
        )
        if args.output_json:
            reporter.export_json(result.findings, args.output_json)
        if args.output_csv:
            reporter.export_csv(result.findings, args.output_csv)
        if args.output_sarif:
            reporter.export_sarif(result.findings, args.output_sarif)
        print(json.dumps({
            "scan_id": result.scan_id,
            "present": result.present_count,
            "fixed": result.fixed_count,
            "reopened": result.reopened_count,
            "uncertain": result.uncertain_count,
        }))
        return 0
    finally:
        await pipeline.close()
        await engine.aclose()


async def _run_mission(args: argparse.Namespace) -> int:
    mstore = MissionStore(args.db_path)
    try:
        if args.mission_action == "status":
            await mstore.connect()
            mission = await mstore.load_mission(args.mission_id)
            if mission is None:
                print(f"[DENY] Mission not found: {args.mission_id}", file=sys.stderr)
                return 2
            tasks = list((await mstore.load_tasks(args.mission_id)).values())
            events = await mstore.list_events(args.mission_id)
            snap = build_mission_dashboard_snapshot(mission=mission, tasks=tasks, events=events)
            print(json.dumps(snap.to_dict()))
            return 0

        try:
            policy = load_scope_policy_file(args.scope_file)
        except Exception as exc:
            print(f"[DENY] Invalid or missing scope file: {exc}", file=sys.stderr)
            return 2
        if not policy.is_authorized(args.target, "GET"):
            print(f"[DENY] Target is not authorized by scope policy: {args.target}", file=sys.stderr)
            return 2

        scan_id = args.scan_id or f"mission-scan-{uuid.uuid4().hex[:8]}"
        mission_id = args.mission_id or f"mission-{uuid.uuid4().hex[:8]}"
        budget = BudgetManager(default_max_requests=policy.max_requests_budget)
        engine = RequestEngine(policy, config=RequestConfig(allow_private_ips=bool(args.allow_private_ips)))
        pipeline = _pipeline_for(args)
        lstore = AssessmentLedgerStore(args.db_path)
        gate = ApprovalGate()
        for tool_id in args.approve_tool or []:
            gate.grant(scan_id, tool_id, ())
        try:
            ctx = create_context(
                project_id=args.project_id, scan_id=scan_id, scan_date=_utc_now(),
                target_url=args.target, scope=policy, request_engine=engine, budget_manager=budget,
            )
            orch = AssessmentOrchestrator(ctx, pipeline, Reporter(), ledger_store=lstore)
            reg = build_default_tool_registry(orch, approval_gate=gate, enable_lab_fixtures=bool(args.enable_lab_fixtures))
            if args.mission_action == "resume":
                ctrl, recovered = await MissionController.load_and_recover(
                    mission_id=mission_id, store=mstore, session=orch.session,
                    tool_registry=reg, scope_engine=policy, budget_manager=budget,
                    ledger_store=lstore, max_concurrency=policy.max_concurrency,
                )
            else:
                ctrl = await MissionController.create(
                    mission_id=mission_id, objective=args.objective or f"Assess {args.target}",
                    store=mstore, session=orch.session, tool_registry=reg,
                    scope_engine=policy, budget_manager=budget, ledger_store=lstore,
                    max_request_budget=policy.max_requests_budget, max_concurrency=policy.max_concurrency,
                )
                ep_ids = (orch.session.target_endpoint_asset_id,) if orch.session.target_endpoint_asset_id else ()
                t_disc, _ = await ctrl.add_task(
                    title="Discover target surface", capability="surface.discover",
                    asset_ids=ep_ids, tool_input={"url": args.target}, priority=90,
                )
                await ctrl.add_task(
                    title="Inspect defensive headers", capability="headers.assess",
                    asset_ids=ep_ids, tool_input={"url": args.target}, depends_on=(t_disc.task_id,), priority=70,
                )
                recovered = 0
            if getattr(args, "code_path", None):
                from adapters.adapter1.bridge import ingest_into_orchestrator
                ingest_into_orchestrator(
                    orch, args.code_path,
                    advisory_db=getattr(args, "advisory_db", None),
                )
            summary = await ctrl.run(max_cycles=max(1, int(args.max_cycles)))
            await orch.finalize(args.output_json)
            print(json.dumps({
                "mission_id": summary.mission.mission_id,
                "status": summary.mission.status.value,
                "tasks_total": summary.tasks_total,
                "tasks_completed": summary.tasks_completed,
                "tasks_failed": summary.tasks_failed,
                "tasks_blocked": summary.tasks_blocked,
                "tasks_waiting_approval": summary.tasks_waiting_approval,
                "requests_used": summary.requests_used,
                "recovered_tasks": recovered,
            }))
            return 0
        finally:
            await lstore.close()
            await pipeline.close()
            await engine.aclose()
    finally:
        await mstore.close()


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="ai-look", description="AI Look authorized Adapter 2 CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    p_assess = sub.add_parser("assess", help="Run an authorized full-pipeline Adapter 2 assessment")
    p_assess.add_argument("--scope-file", required=True, help="Explicit ScopeAuthorizationPolicy JSON/TOML/YAML file")
    p_assess.add_argument("--target", required=True, help="Authorized target URL")
    p_assess.add_argument("--project-id", required=True, help="Project identifier")
    p_assess.add_argument("--scan-id", default=None)
    p_assess.add_argument("--db-path", default="data/lifecycle.db")
    p_assess.add_argument("--config", default=None)
    p_assess.add_argument("--output-json", default=None)
    p_assess.add_argument("--output-csv", default=None)
    p_assess.add_argument("--output-sarif", default=None)
    p_assess.add_argument("--seed-param", action="append", default=[], help="Seed query parameter key=value")
    p_assess.add_argument("--check-exposures", action="store_true")
    p_assess.add_argument("--enable-lab-fixtures", action="store_true")
    p_assess.add_argument("--approve-tool", action="append", default=[])
    p_assess.add_argument("--source-hints", default=None, help="Optional Adapter 1 SARIF 2.1.0 hints file")
    p_assess.add_argument("--authz-specs", default=None, help="Optional DeclarativeAuthzSpec JSON file")
    p_assess.add_argument("--ai-config", default=None, help="Optional AI providers JSON/TOML/YAML config")
    p_assess.add_argument("--max-cycles", type=int, default=4)
    p_assess.add_argument("--allow-private-ips", action="store_true")
    p_assess.add_argument("--session-file", default=None, help="Local JSON session file (identity_id/role/headers); gitignored, never logged")
    p_assess.add_argument("--session-identity", default=None, help="Override identity_id from the session file")
    p_assess.add_argument("--code-path", default=None, help="Local code path for Adapter-1 SAST/SCA ingestion")
    p_assess.add_argument("--advisory-db", default=None, help="Local SCA advisory JSON")
    p_assess.add_argument("--no-enrich", action="store_true", help="Disable advisory ML/RAG enrichment")
    p_assess.add_argument("--enrich-network", action="store_true", help="Allow live authoritative lookup during enrichment")
    p_assess.add_argument("--llm-profile", default=None, help="Register+test+enable an llm_providers profile (e.g. groq-qwen) in the model router")

    p_retest = sub.add_parser("retest", help="Run a scope-gated finding retest with real verifiers")
    p_retest.add_argument("--scope-file", required=True)
    p_retest.add_argument("--target", required=True)
    p_retest.add_argument("--project-id", required=True)
    p_retest.add_argument("--scan-id", default=None)
    p_retest.add_argument("--db-path", default="data/lifecycle.db")
    p_retest.add_argument("--seed-param", action="append", default=[])
    p_retest.add_argument("--enable-lab-fixtures", action="store_true")
    p_retest.add_argument("--allow-private-ips", action="store_true")
    p_retest.add_argument("--session-file", default=None, help="Local JSON session file (identity_id/role/headers); gitignored, never logged")
    p_retest.add_argument("--session-identity", default=None, help="Override identity_id from the session file")
    p_retest.add_argument("--output-json", default=None)
    p_retest.add_argument("--output-csv", default=None)
    p_retest.add_argument("--output-sarif", default=None)
    p_retest.add_argument("--no-enrich", action="store_true")
    p_retest.add_argument("--enrich-network", action="store_true")

    p_mission = sub.add_parser("mission", help="Run, resume, or inspect a persistent autonomous mission")
    p_mission.add_argument("mission_action", choices=("run", "resume", "status"))
    p_mission.add_argument("--mission-id", default=None)
    p_mission.add_argument("--scope-file", default=None)
    p_mission.add_argument("--target", default=None)
    p_mission.add_argument("--project-id", default="default")
    p_mission.add_argument("--scan-id", default=None)
    p_mission.add_argument("--objective", default="")
    p_mission.add_argument("--db-path", default="data/lifecycle.db")
    p_mission.add_argument("--output-json", default=None)
    p_mission.add_argument("--enable-lab-fixtures", action="store_true")
    p_mission.add_argument("--approve-tool", action="append", default=[])
    p_mission.add_argument("--max-cycles", type=int, default=6)
    p_mission.add_argument("--allow-private-ips", action="store_true")
    p_mission.add_argument("--code-path", default=None)
    p_mission.add_argument("--advisory-db", default=None)
    p_mission.add_argument("--no-enrich", action="store_true")
    p_mission.add_argument("--enrich-network", action="store_true")
    return parser


def cli_main(argv: Optional[Sequence[str]] = None) -> int:
    parser = _build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else 2
    if args.command == "assess":
        return asyncio.run(_run_assess(args))
    if args.command == "retest":
        return asyncio.run(_run_retest(args))
    if args.command == "mission":
        return asyncio.run(_run_mission(args))
    return 2
