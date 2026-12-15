"""main.py - SafeLink application factory (kept small on purpose).

    python -m app            # or: uvicorn app.main:app --host 127.0.0.1

Where things live:  config.py (settings)  security.py (guards, headers, log redaction)  routes.py (endpoints)
                    web.py (the web app at /)  analyzers/ (link, media, message, QR checks)  triage.py (plain-English verdicts)
There are intentionally NO debug / metrics / config-editing routes; GET /owner/status is read-only and token-gated.
"""
from __future__ import annotations

import logging
import os
from typing import Optional

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from . import __version__, forensics, qr_upi, triage                      # noqa: F401  (module attributes used by tests)
from .analyzers.qr_analyzer import (                                       # noqa: F401  (Phase 3 names kept importable)
    analyse_payload as _analyse_payload, overall_risk as _overall_risk, overall_triage as _overall_triage,
    process_qr as _process_qr,
)
from .analyzers.url_analyzer import analyze_url as _scan_url_with_triage   # noqa: F401
from .routes import register_routes
from .security import AccessGuard, Settings, install_log_redaction, install_middleware
from .web import register_web

logging.basicConfig(level=os.getenv("SAFELINK_LOG_LEVEL", "INFO"),
                    format="%(asctime)s %(levelname)s %(name)s: %(message)s")
logger = logging.getLogger("safelink.api")


def create_app(settings: Optional[Settings] = None) -> FastAPI:
    settings = settings or Settings.from_env()
    install_log_redaction()                      # secrets, query strings, PINs and OTPs never reach a log line

    app = FastAPI(
        title="SafeLink",
        version=__version__,
        description="Link, photo/file and message checker with plain-English scam triage.",
        # Interactive docs and the OpenAPI schema describe the whole API: local development only.
        docs_url="/docs" if settings.docs_enabled else None,
        redoc_url=None,
        openapi_url="/openapi.json" if settings.docs_enabled else None,
    )
    app.state.settings = settings

    # ---- safe, generic error responses (no stack traces, no echoed input, no paths) ----
    @app.exception_handler(RequestValidationError)
    async def validation_error(request: Request, exc: RequestValidationError) -> JSONResponse:
        problems = []
        for err in exc.errors()[:10]:
            unknown = err.get("type") == "extra_forbidden"   # the key itself is attacker-chosen: do not echo it
            field = "(unknown field)" if unknown else ".".join(str(p) for p in err.get("loc", ()) if p != "body")[:60]
            problems.append({"field": field, "problem": str(err.get("msg", "invalid value"))[:120]})
        return JSONResponse(status_code=422, content={"detail": "Invalid request.", "errors": problems})

    @app.exception_handler(Exception)
    async def unhandled_error(request: Request, exc: Exception) -> JSONResponse:
        logger.error("Unhandled error on %s %s (%s)", request.method, request.url.path, type(exc).__name__,
                     exc_info=True)  # details go to the (redacted) server log only
        return JSONResponse(status_code=500, content={"detail": "Internal error while scanning. Please try again."})

    guard = AccessGuard(settings)
    register_routes(app, settings, guard)
    ui_paths = register_web(app)
    install_middleware(app, settings, ui_paths)
    return app


app = create_app()
