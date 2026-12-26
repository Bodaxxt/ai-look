"""Security middleware, loopback enforcement, CSRF guards, and error hygiene."""
from __future__ import annotations

from typing import FrozenSet
from urllib.parse import urlsplit

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import Response

CSP_POLICY = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data:; "
    "font-src 'self' data:; "
    "connect-src 'self'; "
    "frame-ancestors 'none'; "
    "base-uri 'self'; "
    "form-action 'self'"
)

_STATE_CHANGING_METHODS: FrozenSet[str] = frozenset({"POST", "PUT", "PATCH", "DELETE"})
_LOOPBACK_HOSTS: FrozenSet[str] = frozenset({"127.0.0.1", "localhost", "::1"})
CLIENT_HEADER_NAME = "x-ailook-client"
CLIENT_HEADER_VALUE = "web-console"


def is_loopback_host(host: str) -> bool:
    clean = (host or "").strip().lower()
    if clean.startswith("[") and clean.endswith("]"):
        clean = clean[1:-1]
    return clean in _LOOPBACK_HOSTS


def _extract_host_from_header(host_header: str) -> str:
    raw = (host_header or "").strip()
    if not raw:
        return ""
    if raw.startswith("["):
        end = raw.find("]")
        return raw[1:end] if end > 1 else ""
    return raw.split(":", 1)[0]


def _is_loopback_origin_url(url_value: str) -> bool:
    try:
        parts = urlsplit(url_value.strip())
    except Exception:
        return False
    if parts.scheme.lower() not in ("http", "https"):
        return False
    return is_loopback_host(parts.hostname or "")


class SecurityMiddleware(BaseHTTPMiddleware):
    """Applies strict CSP/security headers and guards mutating API requests."""

    def __init__(self, app, *, allow_test_host: bool = False) -> None:
        super().__init__(app)
        self._allow_test_host = allow_test_host

    def _host_allowed(self, hostname: str) -> bool:
        if is_loopback_host(hostname):
            return True
        return self._allow_test_host and hostname.lower() in {"testserver", "test"}

    async def dispatch(self, request: Request, call_next) -> Response:
        path = request.url.path or "/"
        is_api = path.startswith("/api/")

        if is_api:
            host_name = _extract_host_from_header(request.headers.get("host", ""))
            if not self._host_allowed(host_name):
                return JSONResponse(
                    status_code=403,
                    content={"error": {"code": "HOST_REJECTED", "message": "Only loopback Host headers are permitted."}},
                )

            if request.method.upper() in _STATE_CHANGING_METHODS:
                origin = request.headers.get("origin")
                if origin and not _is_loopback_origin_url(origin):
                    if not (self._allow_test_host and origin.startswith("http://test")):
                        return JSONResponse(
                            status_code=403,
                            content={"error": {"code": "ORIGIN_REJECTED", "message": "Cross-origin state-changing request blocked."}},
                        )
                referer = request.headers.get("referer")
                if referer and not _is_loopback_origin_url(referer):
                    if not (self._allow_test_host and referer.startswith("http://test")):
                        return JSONResponse(
                            status_code=403,
                            content={"error": {"code": "REFERER_REJECTED", "message": "Cross-origin Referer header blocked."}},
                        )
                client_hdr = (request.headers.get(CLIENT_HEADER_NAME) or "").strip()
                if client_hdr != CLIENT_HEADER_VALUE:
                    return JSONResponse(
                        status_code=403,
                        content={
                            "error": {
                                "code": "CSRF_HEADER_REQUIRED",
                                "message": "State-changing API calls require header X-AILook-Client: web-console.",
                            }
                        },
                    )

        response = await call_next(request)
        response.headers.setdefault("Content-Security-Policy", CSP_POLICY)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        response.headers.setdefault("X-XSS-Protection", "0")
        if is_api:
            response.headers.setdefault("Cache-Control", "no-store")
        return response


def install_error_handlers(app: FastAPI) -> None:
    """Register clean JSON error handlers that never leak tracebacks."""

    @app.exception_handler(StarletteHTTPException)
    async def _http_exc(_req: Request, exc: StarletteHTTPException) -> JSONResponse:
        detail = exc.detail
        if isinstance(detail, dict) and "code" in detail and "message" in detail:
            payload = {"error": {"code": str(detail["code"]), "message": str(detail["message"])}}
        else:
            payload = {"error": {"code": f"HTTP_{exc.status_code}", "message": str(detail)[:400]}}
        return JSONResponse(status_code=exc.status_code, content=payload)

    @app.exception_handler(RequestValidationError)
    async def _val_exc(_req: Request, exc: RequestValidationError) -> JSONResponse:
        issues = []
        for err in exc.errors()[:10]:
            loc = ".".join(str(x) for x in err.get("loc", ()))
            issues.append(f"{loc}: {err.get('msg', 'invalid')}")
        return JSONResponse(
            status_code=422,
            content={
                "error": {
                    "code": "VALIDATION_ERROR",
                    "message": "Invalid request payload.",
                    "details": issues,
                }
            },
        )

    @app.exception_handler(Exception)
    async def _unhandled(_req: Request, exc: Exception) -> JSONResponse:
        # Never expose raw stack traces or internal secrets to browser clients.
        return JSONResponse(
            status_code=500,
            content={
                "error": {
                    "code": "INTERNAL_ERROR",
                    "message": f"An unexpected backend error occurred ({type(exc).__name__}).",
                }
            },
        )
