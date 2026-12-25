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
    return parser


async def _run(args: argparse.Namespace) -> int:
    settings = load_settings(args.config)
    if getattr(args, "ml", False):
        settings.ml.enabled = True
    if getattr(args, "ml_model", None):
        settings.ml.model_path = args.ml_model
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

    pipeline = FindingsPipeline.from_settings(settings)
    await pipeline.db_manager.connect()
    try:
        print(
            f"{settings.app.name} ({settings.app.environment}) core initialized. "
            "Use `python main.py scan <target> --authorized`, "
            "`python main.py scan-code <path>`, or `python main.py benchmark`."
        )
    finally:
        await pipeline.close()
    return 0


async def main(
    config_path: str | Path = "config.yaml",
    argv: Optional[Sequence[str]] = None,
) -> int:
    if argv is None:
        args = build_parser().parse_args(["--config", str(config_path)])
    else:
        args = build_parser().parse_args(list(argv))
    return await _run(args)


def cli(argv: Optional[Sequence[str]] = None) -> int:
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
