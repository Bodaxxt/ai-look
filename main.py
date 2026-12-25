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
        code.add_argument(
            "--fail-on-findings",
            action="store_true",
            help="Exit 1 when present findings exist (default exit 0)",
        )
    return parser


async def _run(args: argparse.Namespace) -> int:
    settings = load_settings(args.config)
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
    except (FileNotFoundError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(cli())
