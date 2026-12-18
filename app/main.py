"""PromptFirewall application entry point.

Security posture of the HTTP layer itself:
- Loopback bind by default (PF_HOST/PF_PORT via ``python -m app.main``),
  Host-header allow-list (PF_ALLOWED_HOSTS).
- 64 KiB request-body cap (413) enforced while streaming, before routing,
  so chunked bodies cannot exhaust memory (AUD-03).
- POST endpoints require exactly application/json (415 otherwise).
- Cross-origin POSTs are rejected (403) unless the Origin host *and port*
  match the request (loopback aliases interchangeable) — AUD-08.
- Strict security headers on every response, including errors (AUD-07);
  CSP is self-only (the dashboard uses no CDN or external assets).
- Structured JSON errors (``{"error": …}``) for every failure, including
  routing 404/405 (AUD-06); unexpected failures return a generic 500
  with no traceback or internal detail.
- Logs record method/path/status only — never request bodies; logged
  paths are sanitized against log injection (AUD-23).
"""

from __future__ import annotations

import json
import logging
import re
import sys
import time
import uuid
from urllib.parse import urlparse

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from starlette.exceptions import HTTPException as StarletteHTTPException

from app.api import analytics, demo, logs, meta, scan
from app.config import APP_VERSION, Settings, load_settings
from app.database import Database
from app.platform import routes_admin, routes_auth, routes_org, routes_v1
from app.platform.db import PlatformDB
from app.platform.ratelimit import SlidingWindowLimiter
from app.platform.services import PlatformError
from app.security.injection_detector import InjectionDetector, load_rules
from app.security.policy_engine import load_thresholds
from app.services.audit_service import AuditService
from app.services.demo_control import DemoControlService
from app.services.demo_service import DemoService
from app.services.scanner import Scanner

logger = logging.getLogger("promptfirewall")

_LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}
_LOG_UNSAFE_RE = re.compile(r"[\x00-\x1f\x7f]")

_SECURITY_HEADERS = {
    "Content-Security-Policy": (
        "default-src 'self'; script-src 'self'; style-src 'self'; "
        "img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; "
        "base-uri 'self'; form-action 'self'"
    ),
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
}


def _error(status_code: int, detail: str) -> JSONResponse:
    # Headers ride on the error response itself (AUD-07): early-return
    # middleware errors and ServerErrorMiddleware 500s never pass the
    # header-adding step after call_next.
    return JSONResponse(
        status_code=status_code,
        content={"error": detail},
        headers=dict(_SECURITY_HEADERS),
    )


def _host_allowed(request: Request, allowed_hosts: tuple[str, ...]) -> bool:
    """Validate the Host header against the allow-list (AUD-22)."""
    host_header = request.headers.get("host", "")
    if not host_header:
        return False
    hostname = urlparse(f"//{host_header}").hostname
    return hostname is not None and hostname.lower() in allowed_hosts


def _origin_allowed(request: Request) -> bool:
    """Same-origin check for POSTs, port-aware (AUD-08).

    Allowed when the Origin host equals the request host, or both are
    loopback aliases — and the ports match in both cases. A page served
    from another loopback port is a different origin and is rejected.
    """
    origin = request.headers.get("origin")
    if not origin:
        return True
    parsed = urlparse(origin)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return False
    origin_host = parsed.hostname.lower()
    origin_port = parsed.port or (443 if parsed.scheme == "https" else 80)
    # Behind a TLS-terminating proxy (e.g. Railway), request.url reflects
    # the internal http://host:8000 hop while the browser Origin carries
    # the public https host and port 443. Prefer the forwarded values so
    # same-origin POSTs are not falsely rejected as cross-origin.
    forwarded_host = request.headers.get("x-forwarded-host", "").split(",")[0].strip()
    forwarded_proto = request.headers.get("x-forwarded-proto", "").split(",")[0].strip().lower()
    forwarded_port = request.headers.get("x-forwarded-port", "").split(",")[0].strip()
    if forwarded_host:
        request_host = (urlparse(f"//{forwarded_host}").hostname or "").lower()
        if forwarded_port.isdigit():
            request_port = int(forwarded_port)
        elif forwarded_proto == "https":
            request_port = 443
        elif forwarded_proto == "http":
            request_port = 80
        else:
            request_port = origin_port
    else:
        request_host = (request.url.hostname or "").lower()
        request_port = request.url.port or (443 if request.url.scheme == "https" else 80)
    if origin_port != request_port:
        return False
    if origin_host == request_host:
        return True
    return origin_host in _LOOPBACK_HOSTS and request_host in _LOOPBACK_HOSTS


def _safe_log_value(value: str) -> str:
    """Strip control characters so crafted paths cannot split log lines."""
    return _LOG_UNSAFE_RE.sub("?", value)


def create_app(settings: Settings | None = None) -> FastAPI:
    """Application factory (tests inject a temp-DB Settings)."""
    settings = settings or load_settings()
    logging.basicConfig(
        level=getattr(logging, settings.log_level, logging.INFO),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )

    database = Database(settings.db_path)
    audit = AuditService(database)
    detector = InjectionDetector(load_rules(settings.rules_path))
    thresholds = load_thresholds(settings.policies_path)
    scanner = Scanner(
        detector, audit, max_text=settings.max_text, thresholds=thresholds
    )
    demo_service = DemoService(scanner)
    # Samples are static demo data: load once at startup (AUD-26) and
    # fail fast with a clear message if the file is broken.
    try:
        samples = json.loads(settings.samples_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise RuntimeError(
            f"Cannot load sample prompts from {settings.samples_path}: {exc}"
        ) from exc
    if not isinstance(samples, list):
        raise RuntimeError(f"Sample prompts file {settings.samples_path} must be a JSON list.")
    demo_control = DemoControlService(
        scanner, demo_service, audit, samples, settings.dataset_path
    )

    app = FastAPI(
        title="PromptFirewall",
        description="Local-first defensive gateway for LLM prompt-injection and sensitive-data scanning.",
        version=APP_VERSION,
        # Swagger/ReDoc UIs load CDN assets that our CSP blocks, leaving
        # a broken page (AUD-21). The machine-readable /openapi.json
        # stays available; docs/API.md is the human reference.
        docs_url=None,
        redoc_url=None,
    )
    app.state.settings = settings
    app.state.database = database
    app.state.audit = audit
    app.state.scanner = scanner
    app.state.demo_service = demo_service
    app.state.demo_control = demo_control
    app.state.samples = samples
    # v4.0.0 platform layer (accounts/orgs/keys/policies/usage). A
    # separate SQLite file; the v3 events store above is untouched.
    app.state.platform = PlatformDB(
        settings.platform_db_path,
        secret_key=settings.secret_key,
        superadmin_email=settings.superadmin_email,
        superadmin_password=settings.superadmin_password,
    )
    app.state.rate_limiter = SlidingWindowLimiter(settings.rate_limit_per_minute)

    @app.middleware("http")
    async def security_middleware(request: Request, call_next):
        started = time.perf_counter()

        if not _host_allowed(request, settings.allowed_hosts):
            return _error(400, "Invalid host header.")

        if request.method in ("POST", "PUT", "PATCH"):
            # Exact media-type match (AUD-20): parameters such as
            # "; charset=utf-8" are fine, "application/jsonx" is not.
            media_type = request.headers.get("content-type", "").split(";")[0].strip().lower()
            if media_type != "application/json":
                return _error(415, "Content-Type must be application/json.")
            content_length = request.headers.get("content-length")
            if content_length is not None:
                try:
                    if int(content_length) > settings.max_body_bytes:
                        return _error(413, "Request body too large.")
                except ValueError:
                    return _error(400, "Invalid Content-Length header.")
            # Stream with a running cap (AUD-03): a chunked body without
            # Content-Length must not be buffered in full before the
            # size check. The bounded bytes are cached for downstream
            # JSON parsing via request._body.
            body = bytearray()
            async for chunk in request.stream():
                body.extend(chunk)
                if len(body) > settings.max_body_bytes:
                    return _error(413, "Request body too large.")
            request._body = bytes(body)
            if not _origin_allowed(request):
                return _error(403, "Cross-origin requests are not allowed.")

        response = await call_next(request)
        for header, value in _SECURITY_HEADERS.items():
            response.headers.setdefault(header, value)
        if request.url.path.startswith("/api/v1/"):
            # Developer-API correlation header (v4.0.0); bodies also
            # carry request_id for clients that log payloads.
            response.headers.setdefault("X-Request-Id", uuid.uuid4().hex)
        elapsed_ms = (time.perf_counter() - started) * 1000
        logger.info(
            "%s %s -> %s (%.1f ms)",
            _safe_log_value(request.method),
            _safe_log_value(request.url.path),
            response.status_code,
            elapsed_ms,
        )
        return response

    # Register for Starlette's HTTPException (the parent class): routing
    # 404/405 raise that class, and a handler registered only for
    # FastAPI's subclass never sees them (AUD-06).
    @app.exception_handler(StarletteHTTPException)
    async def http_exception_handler(
        _request: Request, exc: StarletteHTTPException
    ) -> JSONResponse:
        return _error(exc.status_code, str(exc.detail))

    @app.exception_handler(RequestValidationError)
    async def validation_handler(_request: Request, exc: RequestValidationError) -> JSONResponse:
        messages = [
            f"{'.'.join(str(part) for part in err['loc'])}: {err['msg']}"
            for err in exc.errors()
        ]
        return _error(422, "; ".join(messages) or "Validation failed.")

    @app.exception_handler(Exception)
    async def unhandled_handler(_request: Request, exc: Exception) -> JSONResponse:
        logger.exception("Unhandled error: %s", type(exc).__name__)
        return _error(500, "Internal server error.")

    @app.exception_handler(PlatformError)
    async def platform_error_handler(_request: Request, exc: PlatformError) -> JSONResponse:
        return _error(exc.status, exc.message)

    app.include_router(scan.router)
    app.include_router(demo.router)
    app.include_router(logs.router)
    app.include_router(analytics.router)
    app.include_router(meta.router)
    # v4.0.0 platform routers (legacy routes above are unchanged).
    app.include_router(routes_auth.router)
    app.include_router(routes_org.router)
    app.include_router(routes_v1.router)
    app.include_router(routes_admin.router)

    # v2.0.0: the multi-view web UI lives in web/ and is the single
    # source of truth for frontend assets. It is served under /web
    # (ES modules + CSS) with the app shell at /. StaticFiles keeps
    # path traversal contained, and the self-only CSP above remains
    # valid because every asset is same-origin.
    app.mount("/web", StaticFiles(directory=str(settings.web_dir)), name="web")

    @app.get("/", include_in_schema=False)
    def dashboard() -> FileResponse:
        return FileResponse(settings.web_dir / "index.html")

    return app


def run() -> int:
    """Console entry point: bind using PF_HOST/PF_PORT settings (AUD-11)."""
    try:
        settings = load_settings()
    except ValueError as exc:
        print(f"Configuration error: {exc}", file=sys.stderr)
        return 2
    import uvicorn

    uvicorn.run(create_app(settings), host=settings.host, port=settings.port)
    return 0


# ASGI entry point for `uvicorn app.main:app`. Skipped under
# `python -m app.main`, where run() builds the app from settings.
app = create_app() if __name__ != "__main__" else None

if __name__ == "__main__":
    raise SystemExit(run())
