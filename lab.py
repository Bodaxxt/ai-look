"""Loopback-only lab and benchmark for Sprint 2.

The lab intentionally contains one SQLi-vulnerable endpoint, one reflected
XSS endpoint, and safe twins. It binds only to 127.0.0.1 on an ephemeral port.
"""
from __future__ import annotations

import html
import sqlite3
from contextlib import closing
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, Tuple
from urllib.parse import parse_qs, urlparse

from scanner import ScanOptions, run_scan


class _LabHandler(BaseHTTPRequestHandler):
    db_path = ""
    request_count = 0
    lock = threading.Lock()

    def log_message(self, format, *args):  # noqa: A002 - stdlib signature
        pass

    def _send(self, body: str, status: int = 200, headers=None) -> None:
        payload = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Server", "nginx")
        self.send_header("X-Powered-By", "Express")
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self):  # noqa: N802 - stdlib handler name
        with self.lock:
            type(self).request_count += 1
        parsed = urlparse(self.path)
        query = parse_qs(parsed.query, keep_blank_values=True)
        if parsed.path in {"/", "/lab"}:
            return self._send(
                "<html><body>"
                '<a href="/sqli/vulnerable?id=1">sqli vulnerable</a>'
                '<a href="/sqli/safe?id=1">sqli safe</a>'
                '<a href="/xss/vulnerable?input=hello">xss vulnerable</a>'
                '<a href="/xss/safe?input=hello">xss safe</a>'
                '<a href="https://outside.invalid/">external</a>'
                '<form method="post" action="/search">'
                '<input name="q" value="fixture"></form>'
                "</body></html>"
            )
        if parsed.path in {"/sqli/vulnerable", "/sqli/safe"}:
            value = query.get("id", ["1"])[0]
            connection = sqlite3.connect(self.db_path)
            try:
                if parsed.path.endswith("vulnerable"):
                    rows = connection.execute(
                        f"SELECT name FROM users WHERE id = {value}"
                    ).fetchall()
                else:
                    rows = connection.execute(
                        "SELECT name FROM users WHERE id = ?", (value,)
                    ).fetchall()
                return self._send(f"<html><body>{html.escape(repr(rows))}</body></html>")
            except sqlite3.Error as exc:
                return self._send(
                    f"<html><body>sqlite3.OperationalError: {html.escape(str(exc))}</body></html>",
                    status=500,
                )
            finally:
                connection.close()
        if parsed.path == "/xss/vulnerable":
            value = query.get("input", [""])[0]
            return self._send(f"<html><body>{value}</body></html>")
        if parsed.path == "/xss/safe":
            value = query.get("input", [""])[0]
            return self._send(
                f"<html><body>{html.escape(value, quote=True)}</body></html>"
            )
        return self._send("not found", status=404)

    def do_POST(self):  # noqa: N802 - stdlib handler name
        with self.lock:
            type(self).request_count += 1
        length = min(int(self.headers.get("Content-Length") or 0), 65536)
        body = self.rfile.read(length).decode("utf-8", errors="replace")
        if urlparse(self.path).path == "/search":
            value = parse_qs(body).get("q", [""])[0]
            return self._send(
                f"<html><body>results for {html.escape(value, quote=True)}</body></html>"
            )
        return self._send("not found", status=404)


def start_lab() -> Tuple[ThreadingHTTPServer, threading.Thread, str, Path]:
    tmp = tempfile.NamedTemporaryFile(prefix="ailook-lab-", suffix=".sqlite", delete=False)
    tmp.close()
    db_path = Path(tmp.name)
    with closing(sqlite3.connect(db_path)) as connection, connection:
        connection.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT)")
        connection.execute("INSERT INTO users(id, name) VALUES (1, 'fixture-user')")
    handler = type("LabHandler", (_LabHandler,), {"db_path": str(db_path), "request_count": 0})
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    server.daemon_threads = False
    server.block_on_close = True
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    host, port = server.server_address
    return server, thread, f"http://{host}:{port}/lab", db_path


def stop_lab(server: ThreadingHTTPServer, thread: threading.Thread, db_path: Path) -> None:
    server.shutdown()
    server.server_close()
    thread.join(timeout=5)
    deadline = time.monotonic() + 5
    while True:
        try:
            db_path.unlink()
            return
        except FileNotFoundError:
            return
        except PermissionError:
            if time.monotonic() >= deadline:
                raise
            time.sleep(0.05)


async def run_benchmark(*, settings=None, pipeline=None) -> Dict[str, Any]:
    """Run the scanner against the loopback lab and score confirmed findings."""
    server, thread, target, db_path = start_lab()
    started = time.monotonic()
    try:
        result = await run_scan(
            ScanOptions(
                target_url=target,
                authorized=True,
                allowed_hosts=["127.0.0.1"],
                max_pages=10,
                max_depth=1,
                max_requests=300,
                max_seconds=120,
                project_id="ai-look-lab-benchmark",
                allow_private_ips=True,
            ),
            settings=settings,
            pipeline=pipeline,
        )
    finally:
        stop_lab(server, thread, db_path)
    report = result.report
    expected = {
        ("SQL_INJECTION", "/sqli/vulnerable", "id"),
        ("XSS", "/xss/vulnerable", "input"),
    }
    confirmed = {
        (
            finding["type"],
            urlparse(finding["target"]).path,
            finding["parameter"],
        )
        for finding in report["findings"]
        if finding["type"] in {"SQL_INJECTION", "XSS"}
        and finding["observation_status"] == "PRESENT"
    }
    true_positive = len(expected & confirmed)
    false_positive = len(confirmed - expected)
    false_negative = len(expected - confirmed)
    precision = (
        true_positive / (true_positive + false_positive)
        if true_positive + false_positive
        else 0.0
    )
    recall = (
        true_positive / (true_positive + false_negative)
        if true_positive + false_negative
        else 0.0
    )
    coverage_records = report["coverage_records"]
    executed = sum(
        1 for item in coverage_records if item["outcome"] in {"PRESENT", "ABSENT"}
    )
    return {
        "target": "loopback lab",
        "duration_seconds": round(time.monotonic() - started, 3),
        "scan_duration_seconds": report["duration_seconds"],
        "request_count": report["request_count"],
        "pages_crawled": len(report["crawl"]["pages"]),
        "inputs_discovered": len(report["crawl"]["inputs"]),
        "coverage_records": len(coverage_records),
        "coverage_executed": executed,
        "coverage_ratio": round(executed / len(coverage_records), 4) if coverage_records else 0.0,
        "expected_confirmed": sorted(expected),
        "confirmed": sorted(confirmed),
        "true_positive": true_positive,
        "false_positive": false_positive,
        "false_negative": false_negative,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "findings": len(report["findings"]),
        "candidates": len(report["candidates"]),
        "skipped": len(report["skipped"]),
        "blocked": len(report["blocked"]),
        "xss_outcomes": [
            item["outcome"] for item in report["xss_verification_reports"]
        ],
        "sqli_outcomes": [
            item["outcome"] for item in report["verification_reports"]
        ],
        "report": report,
    }
