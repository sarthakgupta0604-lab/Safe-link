"""routes.py - the HTTP endpoints. Thin on purpose: validate input, call an analyzer, return its model.

Product endpoints          Backward-compatible aliases (Phase 1-3)
  POST /check/link           POST /api/scan/url
  POST /check/media          POST /api/scan/qr   (QR-only response shape)
  POST /check/message        POST /api/scan/sandbox (opt-in, Phase 2)
  GET  /owner/status
  GET  /health
"""
from __future__ import annotations

import time
from datetime import datetime, timezone
from typing import Optional
from urllib.parse import unquote

from fastapi import Depends, FastAPI, File, HTTPException, Request, UploadFile
from fastapi.concurrency import run_in_threadpool

from . import __version__, forensics, qr_upi
from .analyzers import media_analyzer, message_analyzer, qr_analyzer
from .analyzers.url_analyzer import analyze_url
from .schemas import (
    MediaScanResponse, MessageScanRequest, MessageScanResponse, OwnerStatus, QrScanResponse,
    SandboxScanRequest, SandboxScanResponse, UrlScanRequest, UrlScanResponse,
)
from .security import AccessGuard, Settings

MAX_UPLOAD_BYTES = qr_upi.MAX_IMAGE_BYTES
_STARTED = time.monotonic()


def _link_scan(req: UrlScanRequest) -> UrlScanResponse:
    try:
        return analyze_url(req.url, expand=req.expand, check_whois=req.check_whois, check_ssl=req.check_ssl)
    except forensics.InvalidURLError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


async def _read_file(request: Request) -> tuple[bytes, Optional[str], Optional[str]]:
    """Read ONE uploaded file into memory. Accepts multipart (field 'file') or a raw body.

    The raw form (Content-Type: the file's type, header X-Filename: url-encoded name) is what the web app and the
    extension use; it never touches a temporary file, so the upload exists only in memory.
    """
    content_type = request.headers.get("content-type", "")
    if content_type.lower().startswith("multipart/form-data"):
        form = await request.form()
        upload = form.get("file")
        if upload is None or not hasattr(upload, "read"):
            raise HTTPException(status_code=422, detail="Attach one file in the 'file' field.")
        data = await upload.read(MAX_UPLOAD_BYTES + 1)
        name, ctype = getattr(upload, "filename", None), getattr(upload, "content_type", None)
    else:
        data = await request.body()
        name = unquote(request.headers.get("x-filename", ""))[:200] or None
        ctype = content_type.split(";")[0].strip() or None
    if not data:
        raise HTTPException(status_code=400, detail="The uploaded file is empty.")
    if len(data) > MAX_UPLOAD_BYTES:
        raise HTTPException(status_code=413, detail=f"File is too large (limit {MAX_UPLOAD_BYTES // (1024 * 1024)} MB).")
    return data, name, ctype


def register_routes(app: FastAPI, settings: Settings, guard: AccessGuard) -> None:
    api = [Depends(guard.api)]

    @app.get("/health", tags=["meta"])
    async def health() -> dict[str, str]:
        if settings.is_local:
            return {"status": "ok", "version": __version__}
        return {"status": "ok"}

    # ---- product endpoints ----
    @app.post("/check/link", response_model=UrlScanResponse, tags=["check"], dependencies=api)
    async def check_link(req: UrlScanRequest) -> UrlScanResponse:
        return await run_in_threadpool(_link_scan, req)

    @app.post("/check/media", response_model=MediaScanResponse, tags=["check"], dependencies=api)
    async def check_media(request: Request) -> MediaScanResponse:
        data, name, ctype = await _read_file(request)
        try:
            return await run_in_threadpool(media_analyzer.analyze_media, data, name, ctype)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

    @app.post("/check/message", response_model=MessageScanResponse, tags=["check"], dependencies=api)
    async def check_message(req: MessageScanRequest) -> MessageScanResponse:
        try:
            return await run_in_threadpool(message_analyzer.analyze_message, req.text, req.channel)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

    @app.get("/owner/status", response_model=OwnerStatus, tags=["owner"], dependencies=[Depends(guard.owner)])
    async def owner_status() -> OwnerStatus:
        """Single-admin status page. Reports settings only - never any key, token or scan content."""
        return OwnerStatus(
            version=__version__, env=settings.env, zero_retention=settings.zero_retention,
            sandbox_enabled=settings.sandbox_enabled, ai_triage=settings.ai_triage,
            api_key_required=bool(settings.api_key), rate_limit_per_minute=settings.rate_limit_per_minute,
            uptime_seconds=int(time.monotonic() - _STARTED),
        )

    # ---- Phase 1-3 aliases (thin: same analyzers) ----
    @app.post("/api/scan/url", response_model=UrlScanResponse, tags=["compat"], dependencies=api)
    async def scan_url(req: UrlScanRequest) -> UrlScanResponse:
        return await run_in_threadpool(_link_scan, req)

    @app.post("/api/scan/qr", response_model=QrScanResponse, tags=["compat"], dependencies=api)
    async def scan_qr(file: UploadFile = File(..., description="PNG/JPEG/WebP/BMP image containing a QR code")) -> QrScanResponse:
        data = await file.read(MAX_UPLOAD_BYTES + 1)
        if not data:
            raise HTTPException(status_code=400, detail="The uploaded file is empty.")
        if len(data) > MAX_UPLOAD_BYTES:
            raise HTTPException(status_code=413, detail=f"Image is too large (limit {MAX_UPLOAD_BYTES // (1024 * 1024)} MB).")
        try:
            results = await run_in_threadpool(qr_analyzer.process_qr, data)
        except qr_upi.QRDecodeError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        return QrScanResponse(
            filename=(file.filename or "")[:120] or None,
            qr_count=len(results),
            results=results,
            overall_risk=qr_analyzer.overall_risk(results),
            scanned_at=datetime.now(timezone.utc),
            triage=qr_analyzer.overall_triage(results),
        )

    # Phase 2: the route only EXISTS when SAFELINK_SANDBOX_ENABLED=1 (otherwise a plain 404).
    if settings.sandbox_enabled:
        from . import sandbox  # imported lazily: Phase 1 never needs Playwright

        @app.post("/api/scan/sandbox", response_model=SandboxScanResponse, tags=["compat"],
                  dependencies=[Depends(guard.sandbox)])
        async def scan_sandbox(req: SandboxScanRequest) -> SandboxScanResponse:
            try:
                return await run_in_threadpool(sandbox.run_sandbox_scan, req.url, static_scan=req.static_scan)
            except sandbox.InvalidURLError as exc:
                raise HTTPException(status_code=422, detail=str(exc)) from exc
            except sandbox.SandboxBusy as exc:
                raise HTTPException(status_code=503, detail="The sandbox is busy. Try again shortly.",
                                    headers={"Retry-After": "10"}) from exc
