"""AI Look application entry point and Sprint 2 CLI."""
from __future__ import annotations

import argparse
import asyncio
import json
import logging
import sys
from pathlib import Path
from typing import Optional, Sequence

from config import load_settings
from core_engine import FindingsPipeline
from code_lab import run_code_benchmark
from code_scan import run_code_scan
from lab import run_benchmark
from scanner import AuthorizationError, ScanOptions, run_scan


def configure_logging(level_name: str) -> None:
    level = getattr(logging, level_name.upper(), logging.INFO)
    logging.basicConfig(
        level=level,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )



_ADAPTER2_COMMANDS = frozenset({"assess", "retest", "mission"})


def _adapter2_argv(argv: Optional[Sequence[str]]) -> Optional[list[str]]:
    """Return Adapter-2 CLI argv when a Hamza Phase 17+ command is requested.

    The unified entry point keeps Abdallah's Sprint 1.1-5.2 commands in this
    module and delegates Hamza's scope-required assess/retest/mission commands
    to adapters.adapter2.cli, so neither CLI surface is lost in the merge.
    A leading global --config pair is consumed here because Adapter-2 commands
    define their own --config option where applicable.
    """
    if argv is None:
        return None
    args = list(argv)
    index = 0
    while index < len(args):
        token = args[index]
        if token == "--config" and index + 1 < len(args):
            index += 2
            continue
        if token.startswith("--config="):
            index += 1
            continue
        break
    if index < len(args) and args[index] in _ADAPTER2_COMMANDS:
        return args[index:]
    return None


def _run_adapter2(argv: Sequence[str]) -> int:
    from adapters.adapter2.cli import cli_main

    return int(cli_main(list(argv)))

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ai-look",
        description="Evidence-first authorized web application security scanner.",
    )
    parser.add_argument("--config", default="config.yaml", help="Path to config.yaml")
    subparsers = parser.add_subparsers(dest="command")

    scan = subparsers.add_parser("scan", help="Run an authorized bounded scan")
    scan.add_argument("target", help="Authorized http(s) target URL")
    scan.add_argument(
        "--authorized",
        action="store_true",
        help="Confirm you are authorized to test this target (required)",
    )
    scan.add_argument(
        "--allow-host",
        action="append",
        dest="allowed_hosts",
        help="Allowed host; repeatable. Defaults to the target host only",
    )
    scan.add_argument(
        "--allow-path",
        action="append",
        dest="allowed_paths",
        help="Allowed path prefix; repeatable. Defaults to /",
    )
    scan.add_argument("--project-id", default="ai-look")
    scan.add_argument("--scan-id")
    scan.add_argument("--max-pages", type=int, default=25)
    scan.add_argument("--max-depth", type=int, default=2)
    scan.add_argument("--max-requests", type=int, default=300)
    scan.add_argument("--max-seconds", type=float, default=180.0)
    scan.add_argument("--crawl-seconds", type=float, default=60.0)
    scan.add_argument(
        "--allow-private-ips",
        action="store_true",
        help="Allow private/loopback targets for an authorized local lab",
    )
    scan.add_argument("--no-waf", action="store_true", help="Skip WAF observation")
    scan.add_argument("--ml", action="store_true", help="Enable advisory ML triage for this scan")
    scan.add_argument("--ml-model", help="ML JSON artifact path (default from config)")
    scan.add_argument("--no-enrich", action="store_true", help="Disable advisory ML/RAG enrichment")
    scan.add_argument("--enrich-network", action="store_true", help="Allow live authoritative lookup in enrichment")
    scan.add_argument("--json", dest="json_path", help="Write JSON report to this path")
    scan.add_argument("--csv", dest="csv_path", help="Write findings CSV to this path")

    benchmark = subparsers.add_parser(
        "benchmark", help="Run the loopback lab benchmark"
    )
    benchmark.add_argument("--json", dest="json_path", help="Write benchmark JSON")

    code_benchmark = subparsers.add_parser(
        "code-benchmark", help="Run the offline SAST/SCA fixture benchmark"
    )
    code_benchmark.add_argument("--json", dest="json_path", help="Write benchmark JSON")

    for command, help_text in (
        ("sast", "Run offline Python SAST on a file or directory"),
        ("sca", "Run offline SCA on dependency manifests"),
        ("scan-code", "Run offline SAST and SCA together"),
    ):
        code = subparsers.add_parser(command, help=help_text)
        code.add_argument("path", help="Local file or directory to scan")
        code.add_argument("--project-id", default="ai-look-code")
        code.add_argument("--scan-id")
        code.add_argument("--max-files", type=int, default=2000)
        code.add_argument(
            "--advisory-db",
            help="Local JSON advisory database for SCA (no network lookup)",
        )
        code.add_argument("--json", dest="json_path", help="Write JSON report")
        code.add_argument("--csv", dest="csv_path", help="Write findings CSV")
        code.add_argument("--ml", action="store_true", help="Enable advisory ML triage")
        code.add_argument("--ml-model", help="ML JSON artifact path (default from config)")
        code.add_argument("--no-enrich", action="store_true")
        code.add_argument("--enrich-network", action="store_true")
        code.add_argument(
            "--fail-on-findings",
            action="store_true",
            help="Exit 1 when present findings exist (default exit 0)",
        )
    audit = subparsers.add_parser("audit-dataset", help="Audit pinned OffsecCyber dataset")
    audit.add_argument("--data-dir", default="data/offseccyber")
    audit.add_argument("--download", action="store_true", help="Download pinned revision and verify hashes")
    audit.add_argument("--json", dest="json_path")

    train = subparsers.add_parser("train-ml", help="Train classical ML triage models")
    train.add_argument("--data-dir", default="data/offseccyber")
    train.add_argument("--download", action="store_true")
    train.add_argument("--output", default="models/ml_triage.json")
    train.add_argument("--metrics-json", default="docs/sprint4-ml-metrics.json")
    train.add_argument("--text-mode", choices=("both", "user"), default="both")
    train.add_argument("--no-tree-baselines", action="store_true")

    evaluate = subparsers.add_parser("evaluate-ml", help="Evaluate exported ML artifact")
    evaluate.add_argument("--data-dir", default="data/offseccyber")
    evaluate.add_argument("--model", default="models/ml_triage.json")
    evaluate.add_argument("--json", dest="json_path")

    ml_benchmark = subparsers.add_parser("ml-benchmark", help="Run ML fixture benchmark")
    ml_benchmark.add_argument("--model", default="models/ml_triage.json")
    ml_benchmark.add_argument("--json", dest="json_path")

    predict = subparsers.add_parser("predict-ml", help="Predict class/CWE suggestions for text")
    predict.add_argument("text")
    predict.add_argument("--model", default="models/ml_triage.json")

    audit_big = subparsers.add_parser(
        "audit-bigdata", help="Audit merged Sprint 4.1 corpus sources")
    audit_big.add_argument("--data-dir", default="data/bigdata")
    audit_big.add_argument("--download", action="store_true",
                           help="Download pinned sources and verify hashes")
    audit_big.add_argument("--json", dest="json_path")

    train_big = subparsers.add_parser(
        "train-ml-big", help="Benchmark many ML models on the merged corpus")
    train_big.add_argument("--data-dir", default="data/bigdata")
    train_big.add_argument("--download", action="store_true")
    train_big.add_argument("--metrics-json", default="docs/sprint4-1-metrics.json")
    train_big.add_argument("--export", action="store_true",
                           help="Export winner artifact (only after checking it beats the shipped model)")
    train_big.add_argument("--output", default="models/ml_triage.json")

    lookup = subparsers.add_parser("lookup", help="Direct authoritative CVE/CWE/KEV/EPSS/OSV lookup")
    lookup.add_argument("kind", choices=("cve", "cwe", "kev", "epss", "osv"))
    lookup.add_argument("identifier")
    lookup.add_argument("--offline", action="store_true", help="Use cache only")
    lookup.add_argument("--force-refresh", action="store_true")
    lookup.add_argument("--json", dest="json_path")

    enrich = subparsers.add_parser("enrich", help="Enrich CVE/CWE/OSV identifiers from authoritative sources")
    enrich.add_argument("--cve", action="append", default=[])
    enrich.add_argument("--cwe", action="append", default=[])
    enrich.add_argument("--osv", action="append", default=[])
    enrich.add_argument("--offline", action="store_true")
    enrich.add_argument("--force-refresh", action="store_true")
    enrich.add_argument("--json", dest="json_path")

    rag_index = subparsers.add_parser("rag-index", help="Build local hybrid RAG index")
    rag_index.add_argument("--output", help="Index JSON path (default from config)")
    rag_index.add_argument("--docs", action="append", default=[], help="Markdown/text file or directory; repeatable")
    rag_index.add_argument("--corpus", help="Private/local corpus JSONL to ingest")
    rag_index.add_argument("--corpus-license", help="Required license/provenance label for --corpus")
    rag_index.add_argument("--allowed-source", action="append", default=[])
    rag_index.add_argument("--max-records", type=int, default=50000)
    rag_index.add_argument("--no-seed", action="store_true")

    rag_search = subparsers.add_parser("rag-search", help="Search local hybrid RAG index")
    rag_search.add_argument("query")
    rag_search.add_argument("--index", help="Index JSON path (default from config; seed index if missing)")
    rag_search.add_argument("--top-k", type=int)
    rag_search.add_argument("--method", choices=("bm25", "tfidf", "hybrid", "hybrid_rerank"))
    rag_search.add_argument("--json", dest="json_path")

    rag_benchmark = subparsers.add_parser("rag-benchmark", help="Benchmark BM25/TF-IDF/hybrid RAG retrieval")
    rag_benchmark.add_argument("--index", help="Index JSON path (default seed benchmark index)")
    rag_benchmark.add_argument("--json", dest="json_path")

    report = subparsers.add_parser("report", help="Generate validated Arabic/English report JSON")
    report.add_argument("--input", required=True, help="Findings JSON list or object with findings/coverage")
    report.add_argument("--language", choices=("en", "ar"), default="en")
    report.add_argument("--audience", choices=("technical", "executive"), default="technical")
    report.add_argument("--rag-query")
    report.add_argument("--index", help="RAG index path")
    report.add_argument("--enrich", action="store_true", help="Lookup CWE/CVE facts before reporting")
    report.add_argument("--offline", action="store_true")
    report.add_argument("--use-llm", action="store_true", help="Use configured LLM; template fallback on validation failure")
    report.add_argument("--llm-profile", help="Provider profile name; see llm-profiles")
    report.add_argument("--output", help="Write report JSON to this path")

    pipeline_report = subparsers.add_parser(
        "pipeline-report",
        help="Run ML-guided RAG + authoritative enrichment + validated report",
    )
    pipeline_report.add_argument("--input", required=True, help="Findings JSON list or scan report object")
    pipeline_report.add_argument("--ml", action="store_true", help="Enable advisory ML-guided retrieval")
    pipeline_report.add_argument("--ml-model", help="ML JSON artifact path (default from config)")
    pipeline_report.add_argument("--no-rag", action="store_true", help="Disable RAG retrieval")
    pipeline_report.add_argument("--no-enrich", action="store_true", help="Disable authoritative lookup enrichment")
    pipeline_report.add_argument("--index", help="RAG index path")
    pipeline_report.add_argument("--top-k", type=int)
    pipeline_report.add_argument("--language", choices=("en", "ar"), default="en")
    pipeline_report.add_argument("--audience", choices=("technical", "executive"), default="technical")
    pipeline_report.add_argument("--offline", action="store_true", help="Knowledge lookup cache only")
    pipeline_report.add_argument("--use-llm", action="store_true", help="Use configured LLM; opt-in per command")
    pipeline_report.add_argument("--llm-profile", help="Provider profile name; see llm-profiles")
    pipeline_report.add_argument("--output", help="Write pipeline JSON to this path")

    subparsers.add_parser("llm-profiles", help="List replaceable LLM provider profiles")
    llm_health = subparsers.add_parser("llm-health", help="Check LLM provider reachability without generation")
    llm_health.add_argument("--llm-profile", help="Provider profile name; default from config/env")

    ml_rag_benchmark = subparsers.add_parser(
        "ml-rag-benchmark", help="Benchmark generic vs ML-guided RAG retrieval"
    )
    ml_rag_benchmark.add_argument("--index", help="RAG index path (default seed benchmark index)")
    ml_rag_benchmark.add_argument("--json", dest="json_path")

    knowledge_update = subparsers.add_parser(
        "knowledge-update", help="Incrementally update local RAG knowledge from official feeds"
    )
    knowledge_update.add_argument(
        "--sources", default="nvd,kev,epss,osv,cwe",
        help="Comma-separated sources: nvd,kev,epss,osv,cwe",
    )
    knowledge_update.add_argument("--limit", type=int, help="Maximum records per source")
    knowledge_update.add_argument("--index", help="RAG index path")
    knowledge_update.add_argument("--update-dir", help="Local update state/document directory")
    knowledge_update.add_argument("--offline", action="store_true", help="Do not fetch; report offline status")
    knowledge_update.add_argument("--dry-run", action="store_true", help="Fetch/validate without publishing or advancing watermarks")
    knowledge_update.add_argument("--json", dest="json_path")

    knowledge_status = subparsers.add_parser(
        "knowledge-status", help="Show knowledge updater state and index status"
    )
    knowledge_status.add_argument("--index", help="RAG index path")
    knowledge_status.add_argument("--update-dir", help="Local update state/document directory")

    knowledge_rollback = subparsers.add_parser(
        "knowledge-rollback", help="Rollback RAG index to the previous published version"
    )
    knowledge_rollback.add_argument("--index", help="RAG index path")
    knowledge_rollback.add_argument("--update-dir", help="Local update state/document directory")

    unified_benchmark = subparsers.add_parser(
        "unified-benchmark",
        help="Compare deterministic vs +ML vs +ML/RAG vs +LLM(mock) and rules/single/multi-agent on lab fixtures",
    )
    unified_benchmark.add_argument("--json", dest="json_path")
    enrichment_status = subparsers.add_parser(
        "enrichment-status", help="Show ML/RAG/lookup/LLM/knowledge integration status"
    )
    enrichment_status.add_argument("--json", dest="json_path")
    serve = subparsers.add_parser("serve", help="Serve local JSON API (dashboard served by api.server)")
    serve.add_argument("--host")
    serve.add_argument("--port", type=int)
    serve.add_argument("--index", help="RAG index path")
    serve.add_argument("--offline", action="store_true", help="Knowledge lookup cache only")
    return parser


def _knowledge_service(settings, *, offline: bool = False):
    from knowledge import KnowledgeService
    cfg = settings.knowledge
    return KnowledgeService(
        cfg.cache_dir,
        ttl_seconds=cfg.ttl_seconds,
        kev_ttl_seconds=cfg.kev_ttl_seconds,
        timeout=cfg.timeout_seconds,
        offline=offline or cfg.offline,
        min_interval_seconds=cfg.min_interval_seconds,
        proxy=cfg.proxy,
    )


def _load_rag_index(settings, index_path=None):
    from rag import RagIndex, seed_documents
    path = Path(index_path or settings.rag.index_path)
    if path.is_file():
        return RagIndex.load(path)
    return RagIndex.build(seed_documents())


def _knowledge_updater(settings, *, index_path=None, update_dir=None):
    from knowledge_update import KnowledgeUpdater
    from rag import documents_from_markdown, seed_documents
    base_by_id = {}
    project_paths = sorted(Path("docs").glob("*.md")) + [Path("README.md")]
    for doc in seed_documents() + documents_from_markdown(project_paths):
        base_by_id[doc["id"]] = doc
    return KnowledgeUpdater(
        index_path=index_path or settings.rag.index_path,
        update_dir=update_dir or settings.knowledge.update_dir,
        base_documents=list(base_by_id.values()),
        timeout=settings.knowledge.timeout_seconds,
        proxy=settings.knowledge.proxy,
        min_interval_seconds=settings.knowledge.min_interval_seconds,
    )


def _llm_adapter(settings, profile_name=None):
    """Resolve config/env/CLI into one replaceable provider adapter."""
    import os
    from llm_providers import resolve_profile
    from llm_report import OpenAICompatibleLLM

    selected = profile_name or os.environ.get("AI_LOOK_LLM_PROFILE") or settings.ai.provider
    if selected and selected != "custom":
        profile = resolve_profile(selected)
        return OpenAICompatibleLLM(
            enabled=profile.enabled,
            base_url=profile.base_url,
            model=profile.model,
            timeout=profile.timeout_seconds,
            trust_env=settings.ai.trust_env,
            proxy=settings.ai.proxy,
            api_key=profile.api_key(),
            provider=profile.name,
            extra_payload=profile.extra_payload,
        )
    return OpenAICompatibleLLM(
        enabled=settings.ai.enabled,
        base_url=settings.ai.base_url,
        model=settings.ai.model,
        timeout=settings.ai.timeout_seconds,
        trust_env=settings.ai.trust_env,
        proxy=settings.ai.proxy,
        api_key=settings.ai.get_api_key(),
        provider="custom",
    )


def _llm_chain(settings):
    """Default serving chain: QLoRA -> Groq -> deterministic (llm_serving)."""
    from llm_serving import build_explainer_chain

    return build_explainer_chain(
        trust_env=settings.ai.trust_env, proxy=settings.ai.proxy
    )


def _use_chain(args) -> bool:
    """Chain is the default when --use-llm has no explicit profile choice."""
    import os

    return bool(
        getattr(args, "use_llm", False)
        and not getattr(args, "llm_profile", None)
        and not os.environ.get("AI_LOOK_LLM_PROFILE")
    )


def _write_json(path, payload) -> None:
    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")


async def _run(args: argparse.Namespace) -> int:
    config_path = Path(args.config)
    if not config_path.is_file() and config_path == Path("config.yaml"):
        # Zero-arg / installed entry point: fall back to the config shipped
        # beside main.py when the caller runs from another directory. An
        # explicitly named missing config still fails closed below.
        bundled = Path(__file__).resolve().parent / "config.yaml"
        if bundled.is_file():
            config_path = bundled
    settings = load_settings(config_path)
    if getattr(args, "ml", False):
        settings.ml.enabled = True
    if getattr(args, "ml_model", None):
        settings.ml.model_path = args.ml_model
    if getattr(args, "no_enrich", False):
        settings.enrichment.enabled = False
    if getattr(args, "enrich_network", False):
        settings.enrichment.lookup = "network"
    configure_logging(settings.app.log_level)
    if settings.database.path != ":memory:":
        Path(settings.database.path).parent.mkdir(parents=True, exist_ok=True)

    if args.command == "scan":
        options = ScanOptions(
            target_url=args.target,
            authorized=args.authorized,
            allowed_hosts=args.allowed_hosts,
            allowed_path_prefixes=args.allowed_paths or ["/"],
            max_pages=args.max_pages,
            max_depth=args.max_depth,
            max_requests=args.max_requests,
            max_seconds=args.max_seconds,
            crawl_seconds=args.crawl_seconds,
            project_id=args.project_id,
            scan_id=args.scan_id,
            allow_private_ips=args.allow_private_ips,
            include_waf=not args.no_waf,
        )
        result = await run_scan(
            options,
            settings=settings,
            json_path=args.json_path,
            csv_path=args.csv_path,
        )
        summary = {
            "scan_id": result.report["scan_id"],
            "target": result.report["target"],
            "findings": len(result.report["findings"]),
            "candidates": len(result.report["candidates"]),
            "coverage_records": len(result.report["coverage_records"]),
            "request_count": result.report["request_count"],
            "duration_seconds": result.report["duration_seconds"],
            "json": result.json_path,
            "csv": result.csv_path,
        }
        print(json.dumps(summary, indent=2))
        return 0

    if args.command == "benchmark":
        metrics = await run_benchmark(settings=settings)
        printable = {key: value for key, value in metrics.items() if key != "report"}
        if args.json_path:
            path = Path(args.json_path)
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps(metrics, indent=2, default=str), encoding="utf-8")
        print(json.dumps(printable, indent=2, default=str))
        return 0

    if args.command == "code-benchmark":
        metrics = run_code_benchmark()
        if args.json_path:
            path = Path(args.json_path)
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps(metrics, indent=2), encoding="utf-8")
        print(json.dumps(metrics, indent=2))
        return 0

    if args.command in {"sast", "sca", "scan-code"}:
        modes = {"sast", "sca"} if args.command == "scan-code" else {args.command}
        result = await run_code_scan(
            args.path,
            modes=modes,
            settings=settings,
            project_id=args.project_id,
            scan_id=args.scan_id,
            advisory_db=args.advisory_db,
            max_files=args.max_files,
            json_path=args.json_path,
            csv_path=args.csv_path,
        )
        summary = {
            key: result.report[key]
            for key in (
                "scan_id", "project_id", "target", "modes", "network_used",
                "target_code_executed", "duration_seconds", "present_findings",
                "confirmed", "candidates", "fixed", "reopened",
            )
        }
        summary["json"] = result.json_path
        summary["csv"] = result.csv_path
        print(json.dumps(summary, indent=2))
        return 1 if args.fail_on_findings and result.report["present_findings"] else 0

    if args.command in {"audit-bigdata", "train-ml-big"}:
        from ml_bigdata import build_corpus, download_sources, export_winner_artifact, run_big_benchmark
        if args.download:
            print(json.dumps(download_sources(args.data_dir), indent=2))
        if args.command == "audit-bigdata":
            records, audit = build_corpus(args.data_dir)
            corpus_path = Path(args.data_dir) / "corpus_labeled.jsonl"
            with corpus_path.open("w", encoding="utf-8") as handle:
                for record in records:
                    handle.write(json.dumps(record, ensure_ascii=False) + "\n")
            (Path(args.data_dir) / "corpus_audit.json").write_text(
                json.dumps(audit, indent=1, ensure_ascii=False), encoding="utf-8")
            if args.json_path:
                destination = Path(args.json_path); destination.parent.mkdir(parents=True, exist_ok=True)
                destination.write_text(json.dumps(audit, indent=1, ensure_ascii=False), encoding="utf-8")
            print(json.dumps({"labeled_records": len(records), "stages": audit["stages"],
                              "leakage": audit["leakage"]}, indent=2))
            return 0
        result = run_big_benchmark(args.data_dir, args.metrics_json)
        summary = {"winner": result["winner"], "best_config": result["best_config"],
                   "test_results": result["test_results"], "metrics_json": args.metrics_json}
        if args.export:
            summary["artifact"] = export_winner_artifact(
                args.data_dir, args.metrics_json, args.output)
        print(json.dumps(summary, indent=2))
        return 0

    if args.command in {"audit-dataset", "train-ml", "evaluate-ml", "ml-benchmark", "predict-ml"}:
        from ml_training import audit_dataset, download_dataset, evaluate_artifact, train_and_evaluate
        from ml_triage import MLTriage
        if args.command == "predict-ml":
            print(json.dumps(MLTriage.from_path(args.model).predict_text(args.text), indent=2))
            return 0
        if args.command == "ml-benchmark":
            from ml_benchmark import run_ml_benchmark
            metrics = run_ml_benchmark(args.model)
            if args.json_path:
                destination = Path(args.json_path); destination.parent.mkdir(parents=True, exist_ok=True)
                destination.write_text(json.dumps(metrics, indent=2), encoding="utf-8")
            print(json.dumps(metrics, indent=2))
            return 0
        if getattr(args, "download", False):
            print(json.dumps(download_dataset(args.data_dir), indent=2))
        if args.command == "audit-dataset":
            result = audit_dataset(args.data_dir)
            if args.json_path:
                destination = Path(args.json_path); destination.parent.mkdir(parents=True, exist_ok=True)
                destination.write_text(json.dumps(result, indent=2), encoding="utf-8")
            summary = {
                "dataset": result["dataset"], "revision": result["revision"],
                "splits": {k: v["records"] for k, v in result["splits"].items()},
                "cross_split_overlap": result["cross_split_overlap"],
                "json": args.json_path,
            }
            print(json.dumps(summary, indent=2))
            return 0
        if args.command == "train-ml":
            result = train_and_evaluate(
                args.data_dir, args.output, mode=args.text_mode,
                include_tree_baselines=not args.no_tree_baselines,
                checkpoint_path=args.metrics_json,
            )
            destination = Path(args.metrics_json); destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_text(json.dumps(result, indent=2), encoding="utf-8")
            summary = {
                "artifact": result["artifact"],
                "class_valid_macro_f1": {
                    k: v["macro_f1"] for k, v in result["models"]["class_valid"].items()
                },
                "class_test_exported": {
                    k: result["models"]["class_test_exported_json"][k]
                    for k in ("accuracy", "macro_f1", "weighted_f1", "top3_accuracy", "top5_accuracy", "ece_10bin")
                },
                "cwe_test_exported": {
                    k: result["models"]["cwe_test_exported_json"][k]
                    for k in ("accuracy", "macro_f1", "weighted_f1", "top3_accuracy", "top5_accuracy", "ece_10bin")
                },
                "metrics_json": args.metrics_json,
            }
            print(json.dumps(summary, indent=2))
            return 0
        if args.command == "evaluate-ml":
            result = evaluate_artifact(args.data_dir, args.model)
            if args.json_path:
                destination = Path(args.json_path); destination.parent.mkdir(parents=True, exist_ok=True)
                destination.write_text(json.dumps(result, indent=2), encoding="utf-8")
            print(json.dumps({
                "model_version": result["model_version"],
                "class_valid": {k: result["class_valid"][k] for k in ("accuracy", "macro_f1", "top3_accuracy", "ece_10bin")},
                "class_test": {k: result["class_test"][k] for k in ("accuracy", "macro_f1", "top3_accuracy", "ece_10bin")},
                "json": args.json_path,
            }, indent=2))
            return 0

    if args.command in {"lookup", "enrich"}:
        service = _knowledge_service(settings, offline=args.offline)
        if args.command == "lookup":
            method = {
                "cve": service.lookup_cve,
                "cwe": service.lookup_cwe,
                "kev": service.lookup_kev,
                "epss": service.lookup_epss,
                "osv": service.lookup_osv,
            }[args.kind]
            result = method(args.identifier, force_refresh=args.force_refresh)
        else:
            result = service.enrich(
                cve_ids=args.cve, cwe_ids=args.cwe, osv_ids=args.osv,
                force_refresh=args.force_refresh,
            )
        if args.json_path:
            _write_json(args.json_path, result)
        print(json.dumps(result, indent=2, ensure_ascii=False))
        return 0

    if args.command == "rag-index":
        from rag import RagIndex, documents_from_jsonl, documents_from_markdown, seed_documents
        documents = [] if args.no_seed else seed_documents()
        doc_paths = []
        for raw in args.docs:
            path = Path(raw)
            if path.is_dir():
                doc_paths.extend(sorted(path.rglob("*.md")))
                doc_paths.extend(sorted(path.rglob("*.txt")))
            else:
                doc_paths.append(path)
        documents.extend(documents_from_markdown(doc_paths))
        if args.corpus:
            if not args.corpus_license:
                print("--corpus-license is required with --corpus", file=sys.stderr)
                return 2
            documents.extend(documents_from_jsonl(
                args.corpus,
                source="private-corpus",
                license_name=args.corpus_license,
                max_records=args.max_records,
                allowed_sources=set(args.allowed_source) or None,
            ))
        index = RagIndex.build(documents)
        summary = index.save(args.output or settings.rag.index_path)
        print(json.dumps(summary, indent=2, ensure_ascii=False))
        return 0

    if args.command in {"rag-search", "rag-benchmark"}:
        from rag import RagIndex, benchmark_rag, seed_documents
        if args.command == "rag-benchmark" and not args.index:
            index = RagIndex.build(seed_documents())
        else:
            index = _load_rag_index(settings, args.index)
        if args.command == "rag-search":
            result = index.search(
                args.query,
                top_k=args.top_k or settings.rag.top_k,
                method=args.method or settings.rag.method,
            )
        else:
            result = benchmark_rag(index, top_k=settings.rag.top_k)
            result["index_bytes"] = Path(args.index).stat().st_size if args.index and Path(args.index).is_file() else None
        if args.json_path:
            _write_json(args.json_path, result)
        print(json.dumps(result, indent=2, ensure_ascii=False))
        return 0

    if args.command == "llm-profiles":
        from llm_providers import list_profiles
        print(json.dumps([profile.public_dict() for profile in list_profiles()], indent=2, ensure_ascii=False))
        return 0

    if args.command == "llm-health":
        from llm_serving import serving_status

        result = _llm_adapter(settings, args.llm_profile).health_check()
        result["serving"] = serving_status()
        print(json.dumps(result, indent=2, ensure_ascii=False))
        return 0 if result["reachable"] else 2

    if args.command == "report":
        from llm_report import OpenAICompatibleLLM, generate_report
        payload = json.loads(Path(args.input).read_text(encoding="utf-8"))
        if isinstance(payload, list):
            findings, coverage = payload, []
        elif isinstance(payload, dict):
            findings = payload.get("findings") or []
            coverage = payload.get("coverage") or payload.get("coverage_records") or []
        else:
            print("Report input must be a JSON list or object", file=sys.stderr)
            return 2
        rag_results = []
        if args.rag_query:
            rag_results = _load_rag_index(settings, args.index).search(
                args.rag_query, top_k=settings.rag.top_k, method=settings.rag.method
            )["results"]
        enrichment = {}
        if args.enrich:
            cwe_ids = sorted({str(f.get("cwe_id")) for f in findings if isinstance(f, dict) and f.get("cwe_id")})
            cve_ids = sorted({str(f.get("cve_id")) for f in findings if isinstance(f, dict) and f.get("cve_id")})
            enrichment = _knowledge_service(settings, offline=args.offline).enrich(
                cve_ids=cve_ids, cwe_ids=cwe_ids
            )
        if _use_chain(args):
            result = _llm_chain(settings).generate(
                findings=findings, coverage=coverage, enrichment=enrichment,
                rag_results=rag_results, language=args.language,
                audience=args.audience,
            )
        else:
            llm = _llm_adapter(settings, args.llm_profile) if args.use_llm else OpenAICompatibleLLM(enabled=False)
            result = generate_report(
                findings=findings, coverage=coverage, enrichment=enrichment,
                rag_results=rag_results, language=args.language,
                audience=args.audience, llm=llm,
            )
        if args.output:
            _write_json(args.output, result)
        print(json.dumps(result, indent=2, ensure_ascii=False))
        return 0

    if args.command == "pipeline-report":
        from ml_rag_pipeline import run_ml_rag_pipeline
        from ml_triage import MLTriage
        from llm_report import OpenAICompatibleLLM
        payload = json.loads(Path(args.input).read_text(encoding="utf-8"))
        if isinstance(payload, list):
            findings, coverage = payload, []
        elif isinstance(payload, dict):
            findings = payload.get("findings") or payload.get("candidates") or []
            coverage = payload.get("coverage") or payload.get("coverage_records") or []
        else:
            print("Pipeline input must be a JSON list or object", file=sys.stderr)
            return 2
        use_ml = bool(args.ml or settings.ml.enabled)
        triage = MLTriage.try_from_path(settings.ml.model_path) if use_ml else None
        if use_ml and triage is None:
            print("warning: ML model unavailable; continuing without ML guidance", file=sys.stderr)
        result = run_ml_rag_pipeline(
            findings,
            coverage=coverage,
            rag_index=_load_rag_index(settings, args.index),
            knowledge=_knowledge_service(settings, offline=args.offline),
            llm=_llm_adapter(settings, args.llm_profile) if (args.use_llm and not _use_chain(args)) else OpenAICompatibleLLM(enabled=False),
            llm_chain=_llm_chain(settings) if _use_chain(args) else None,
            ml_triage=triage,
            use_ml=use_ml,
            use_rag=not args.no_rag,
            enrich=not args.no_enrich,
            language=args.language,
            audience=args.audience,
            top_k=args.top_k or settings.rag.top_k,
        )
        if args.output:
            _write_json(args.output, result)
        print(json.dumps(result, indent=2, ensure_ascii=False))
        return 0

    if args.command == "ml-rag-benchmark":
        from ml_rag_pipeline import benchmark_ml_rag
        from rag import RagIndex, seed_documents
        index = (
            RagIndex.build(seed_documents()) if not args.index
            else _load_rag_index(settings, args.index)
        )
        result = benchmark_ml_rag(index, top_k=settings.rag.top_k)
        if args.json_path:
            _write_json(args.json_path, result)
        print(json.dumps(result, indent=2, ensure_ascii=False))
        return 0

    if args.command in {"knowledge-update", "knowledge-status", "knowledge-rollback"}:
        updater = _knowledge_updater(
            settings, index_path=args.index, update_dir=args.update_dir
        )
        if args.command == "knowledge-status":
            from knowledge_update import schedule_instructions
            result = {**updater.status(), "schedule": schedule_instructions()}
        elif args.command == "knowledge-rollback":
            result = updater.rollback()
        else:
            sources = [item.strip() for item in args.sources.split(",") if item.strip()]
            result = updater.update(
                sources=sources,
                limit_per_source=args.limit or settings.knowledge.update_limit_per_source,
                offline=args.offline,
                dry_run=args.dry_run,
            )
            if args.json_path:
                _write_json(args.json_path, result)
        print(json.dumps(result, indent=2, ensure_ascii=False))
        return 0 if result.get("ok", result.get("rolled_back", True)) else 2

    if args.command == "unified-benchmark":
        from unified_benchmark import run_unified_benchmark
        result = run_unified_benchmark()
        if args.json_path:
            _write_json(args.json_path, result)
        print(json.dumps(result, indent=2, ensure_ascii=False))
        return 0

    if args.command == "enrichment-status":
        from ai_bridge import llm_status
        from enrichment import EnrichmentOptions, FindingEnricher
        enricher = FindingEnricher(EnrichmentOptions.from_settings(settings))
        updater = _knowledge_updater(settings)
        result = {
            "enrichment": enricher.status(),
            "knowledge": updater.status(),
            "llm": llm_status(),
        }
        if args.json_path:
            _write_json(args.json_path, result)
        print(json.dumps(result, indent=2, ensure_ascii=False, default=str))
        return 0

    if args.command == "serve":
        from api_server import ApiApplication, serve as serve_api
        app = ApiApplication(
            knowledge=_knowledge_service(settings, offline=args.offline),
            rag_index_path=args.index or settings.rag.index_path,
            llm=_llm_adapter(settings),
            database_path=settings.database.path,
            api_token=settings.api.get_api_token(),
            ml_model_path=settings.ml.model_path,
            knowledge_updater=_knowledge_updater(
                settings, index_path=args.index or settings.rag.index_path
            ),
        )
        serve_api(app, host=args.host or settings.api.host, port=args.port or settings.api.port)
        return 0

    pipeline = FindingsPipeline.from_settings(settings)
    await pipeline.db_manager.connect()
    try:
        print(
            f"{settings.app.name} core initialized ({settings.app.environment}). "
            "Use `python main.py scan <target> --authorized`, "
            "`python main.py assess --scope-file <path> --target <url> --project-id <id>`, "
            "`python main.py scan-code <path>`, or `python main.py benchmark`."
        )
    finally:
        await pipeline.close()
    return 0


async def main(
    config_path: str | Path = "config.yaml",
    argv: Optional[Sequence[str]] = None,
) -> int:
    adapter2_argv = _adapter2_argv(argv)
    if adapter2_argv is not None:
        return _run_adapter2(adapter2_argv)
    if argv is None:
        args = build_parser().parse_args(["--config", str(config_path)])
    else:
        args = build_parser().parse_args(list(argv))
    return await _run(args)


def cli(argv: Optional[Sequence[str]] = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")
    adapter2_argv = _adapter2_argv(argv if argv is not None else sys.argv[1:])
    if adapter2_argv is not None:
        return _run_adapter2(adapter2_argv)
    args = build_parser().parse_args(argv)
    try:
        return asyncio.run(_run(args))
    except AuthorizationError as exc:
        print(f"authorization/scope error: {exc}", file=sys.stderr)
        return 2
    except (FileNotFoundError, ValueError, RuntimeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2



if __name__ == "__main__":
    raise SystemExit(cli())
