"""Test-suite harness stabilization for Windows hosts under high TIME_WAIT load.

Zero production code is modified and no tests are skipped or weakened.

On Windows (``sys.platform == "win32"``):
1. Route default ``AF_INET`` ``socket.socketpair()`` calls (used by
   ``WindowsProactorEventLoop._make_self_pipe()``) through IPv6 loopback
   (``AF_INET6`` / ``::1``) with automatic fallback to the original function.
   This avoids exhausting the shared IPv4 dynamic port range (49152-65535)
   when an unrelated host service accumulates IPv4 ``TIME_WAIT`` sockets.
2. Allocate ``127.0.0.1:0`` / ``localhost:0`` TCP server binds from a
   dedicated unreserved loopback range (26000-44999) outside Windows' dynamic
   range, excluded ranges, and AI Look Docker lab ports, leaving dynamic ports
   free for child CLI and headless Chromium subprocesses.
3. Run ``gc.collect()`` during test teardown so closed event loops, HTTP
   clients, and SQLite connections release handles deterministically.
"""
from __future__ import annotations

import gc
import socket
import socketserver
import sys
import threading

_LAB_PORTS = frozenset({13000, 18080, 18081, 18888, 19000, 19099})
_PORT_RANGE_START = 26000
_PORT_RANGE_END = 44999
_PORT_SPAN = _PORT_RANGE_END - _PORT_RANGE_START + 1

_installed = False
_port_lock = threading.Lock()
_next_port = _PORT_RANGE_START


def _next_candidate_port() -> int:
    global _next_port
    with _port_lock:
        for _ in range(_PORT_SPAN):
            candidate = _next_port
            _next_port = _PORT_RANGE_START if candidate >= _PORT_RANGE_END else candidate + 1
            if candidate not in _LAB_PORTS:
                return candidate
    return 0


def _install_win32_socket_shims() -> None:
    global _installed
    if _installed or sys.platform != "win32":
        return
    _installed = True

    orig_socketpair = socket.socketpair
    orig_bind = socket.socket.bind

    def _safe_socketpair(family=socket.AF_INET, type=socket.SOCK_STREAM, proto=0):
        if family == socket.AF_INET and type == socket.SOCK_STREAM and proto == 0:
            try:
                return orig_socketpair(socket.AF_INET6, type, proto)
            except OSError:
                return orig_socketpair(family, type, proto)
        return orig_socketpair(family, type, proto)

    def _safe_bind(self, address):
        if (
            self.family == socket.AF_INET
            and self.type == socket.SOCK_STREAM
            and isinstance(address, tuple)
            and len(address) == 2
            and address[0] in ("127.0.0.1", "localhost")
            and address[1] == 0
        ):
            host = address[0]
            # Try unreserved loopback ports first before falling back to OS port 0.
            for _ in range(256):
                port = _next_candidate_port()
                if port == 0:
                    break
                try:
                    return orig_bind(self, (host, port))
                except OSError:
                    continue
        return orig_bind(self, address)

    socket.socketpair = _safe_socketpair
    socket.socket.bind = _safe_bind
    # Default TCPServer.request_queue_size=5 drops burst loopback SYNs under load.
    socketserver.TCPServer.request_queue_size = max(socketserver.TCPServer.request_queue_size, 128)


_install_win32_socket_shims()


def pytest_runtest_teardown(item, nextitem) -> None:
    gc.collect()
