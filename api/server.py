"""Loopback-default local server entrypoint for the AI Look Web Platform.

Usage:
    python -m api.server
    python -m api.server --port 8420 --db-path data/lifecycle.db
"""
from __future__ import annotations

import argparse
import sys

import uvicorn

from .app import create_app
from .security import is_loopback_host


def main() -> int:
    parser = argparse.ArgumentParser(description="AI Look Local Web Platform Server")
    parser.add_argument("--host", default="127.0.0.1", help="Bind host (loopback enforced by default)")
    parser.add_argument("--port", type=int, default=8420, help="Bind port (default: 8420)")
    parser.add_argument("--db-path", default="data/lifecycle.db", help="Path to SQLite lifecycle database")
    parser.add_argument(
        "--allow-non-loopback",
        action="store_true",
        help="Explicitly allow binding outside loopback (not recommended without TLS/auth proxy)",
    )
    args = parser.parse_args()

    if not is_loopback_host(args.host) and not args.allow_non_loopback:
        print(
            f"[DENY] Refusing to bind to non-loopback host {args.host!r} without --allow-non-loopback.",
            file=sys.stderr,
        )
        return 2

    app = create_app(db_path=args.db_path)
    print(f"AI Look Web Platform listening on http://{args.host}:{args.port} (db={args.db_path})")
    uvicorn.run(app, host=args.host, port=args.port, log_level="info")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
