"""Disposable Command-Injection verification fixture (Phase 20, lab only).

Deliberately mirrors a real-world ``ping``-style endpoint that interpolates
the ``host`` parameter into a shell command, so AI Look's existing
split-nonce printf verifier can demonstrate *actual OS command
interpretation* (not string reflection) inside an isolated container:
non-root, read-only rootfs, no network except the lab networks, resource
capped in Compose. ``/safe`` is the negative control: it reflects the same
input HTML-escaped without any execution.

Harmless by construction: the only commands ever run are ``printf``
invocations composed by the endpoint/verifier canary. No file access, no
network calls, no credentials, no persistence.
"""
from __future__ import annotations

import html
import subprocess
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):  # noqa: A002 - silence default access log
        return

    def _send(self, code: int, body: str) -> None:
        data = body.encode("utf-8", errors="replace")
        self.send_response(code)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        qs = parse_qs(parsed.query, keep_blank_values=True)
        host = (qs.get("host") or [""])[0]
        if parsed.path == "/health":
            return self._send(200, "ok\n")
        if parsed.path == "/safe":
            # Negative control: reflection only, never executed.
            return self._send(200, "host=" + html.escape(host) + "\n")
        if parsed.path == "/cmd":
            # Vulnerable by design (disposable lab fixture): the parameter is
            # interpolated into a shell command, like `ping -c1 <host>`.
            command = "printf 'host='; printf %s " + host
            try:
                proc = subprocess.run(
                    command, shell=True, capture_output=True, timeout=3,
                    cwd="/tmp",
                )
                out = proc.stdout.decode("utf-8", errors="replace")
            except subprocess.TimeoutExpired:
                out = "host=timeout\n"
            return self._send(200, out + "\n")
        return self._send(404, "not found\n")


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", 8000), Handler).serve_forever()
