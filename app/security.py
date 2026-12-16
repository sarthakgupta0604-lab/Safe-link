"""security.py - SafeLink's protective layer ("no public control plane", zero retention).

What lives here
---------------
* Settings / ConfigError   - re-exported from app/config.py (the single source of configuration).
* Zero retention           - ``Cache-Control: no-store`` on every response, nothing written to disk, and a
                             central log redactor (``redact_text`` / ``install_log_redaction``) that masks query
                             strings, tokens, bearer keys, UPI PINs and OTPs before any log line is formatted.
* RateLimiter / AccessGuard - per-client sliding window (429 + Retry-After), then authentication:
      scan routes : SAFELINK_API_KEY -> header X-API-Key; no key + local env -> loopback clients only;
                    no key + production -> 503 (fail closed)
      owner route : SAFELINK_OWNER_TOKEN -> header X-Owner-Token (hmac.compare_digest).
                    503 = not configured, 401 = header missing, 403 = wrong token / not loopback in local mode
* Browser-origin rules     - strict CORS (same origin + chrome-extension:// + explicit SAFELINK_CORS_ORIGINS),
                             Origin check on every request, Host check against DNS rebinding in local mode.
* ASGI middleware          - request body size caps and security headers (CSP, nosniff, frame deny, ...).
"""
from __future__ import annotations

import hmac
import logging
import re
import threading
import time
import traceback
from collections import deque
from typing import Callable, Iterable, Optional

from fastapi import HTTPException, Request

from .config import MIN_API_KEY_LENGTH, ConfigError, Settings

__all__ = ["MIN_API_KEY_LENGTH", "ConfigError", "Settings", "RateLimiter", "AccessGuard", "BodySizeLimitMiddleware",
           "SecurityHeadersMiddleware", "OriginHostGuardMiddleware", "install_middleware", "redact_text",
           "install_log_redaction", "LOOPBACK_CLIENTS", "LOCAL_HOSTNAMES", "QR_UPLOAD_ROUTE", "UPLOAD_ROUTES"]

LOOPBACK_CLIENTS = frozenset({"127.0.0.1", "::1", "localhost", "testclient"})  # "testclient" = Starlette TestClient
LOCAL_HOSTNAMES = frozenset({"127.0.0.1", "localhost", "[::1]", "::1", "testserver"})  # accepted Host values in local mode
QR_UPLOAD_ROUTE = "/api/scan/qr"
UPLOAD_ROUTES = frozenset({QR_UPLOAD_ROUTE, "/check/media"})
MESSAGE_ROUTES = frozenset({"/check/message"})
EXTENSION_ORIGIN_RE = re.compile(r"^chrome-extension://[a-p]{32}$")      # Chrome and Edge extension origins


# --------------------------------------------------------------------------
# Log / exception redaction (zero retention: secrets must not survive in log files either)
# --------------------------------------------------------------------------
_REDACTED = "[redacted]"
_REDACTIONS: list[tuple[re.Pattern[str], str]] = [
    # a UPI payment link carries payee, amount and notes
    (re.compile(r"upi://[^\s\"'<>]+", re.IGNORECASE), "upi://[redacted]"),
    # user:password@ inside a URL
    (re.compile(r"(?i)\b([a-z][a-z0-9+.\-]*://)[^\s/@\"']+:[^\s/@\"']+@"), r"\1[redacted]@"),
    # query strings of any URL ("?a=b&c=d" -> "?[redacted]")
    (re.compile(r"(?i)\b((?:https?|wss?|ftp)://[^\s?#\"'<>]*)\?[^\s#\"'<>]*"), r"\1?[redacted]"),
    # sensitive headers (also matches python dict / JSON renderings such as 'x-api-key': 'abc')
    (re.compile(r"(?i)\b(x-api-key|x-owner-token|authorization|proxy-authorization|cookie|set-cookie)\b(['\"]?\s*[:=]\s*['\"]?)"
                r"(?!\[redacted)(?:(?:bearer|basic|token)\s+)?[^\s,;\"'}\])]+"), r"\1\2" + _REDACTED),
    (re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=\-]{8,}"), "Bearer " + _REDACTED),
    # key=value / "key": "value" secrets
    (re.compile(r"(?i)\b(api[_-]?key|apikey|owner[_-]?token|access[_-]?token|token|secret|password|passwd|pwd|"
                r"upi[_-]?pin|mpin|pin|otp|cvv|auth)\b(['\"]?\s*[:=]\s*['\"]?)(?!\[redacted)[^\s&,;\"'}\])]+"), r"\1\2" + _REDACTED),
    # natural language: "your OTP is 482913", "UPI PIN 1234"
    (re.compile(r"(?i)\b(upi\s*pin|mpin|otp|cvv|pin)\b([^0-9\n]{0,15})\d{3,8}\b"), r"\1\2" + _REDACTED),
    (re.compile(r"(?i)\b\d{4,8}(?=\s+is\s+(?:your|the)\s+(?:otp|pin|upi pin|mpin|cvv)\b)"), _REDACTED),
    # card / Aadhaar sized numbers
    (re.compile(r"\b(?:\d[ \-]?){12,19}\b"), "[redacted-number]"),
    # long opaque strings are almost always keys or tokens
    (re.compile(r"\b[A-Za-z0-9_\-]{32,}\b"), "[redacted-token]"),
]


def redact_text(text: str) -> str:
    """Mask anything secret-looking in ``text``. Pure, fast and safe to call on every log line."""
    if not text:
        return text
    for pattern, replacement in _REDACTIONS:
        text = pattern.sub(replacement, text)
    return text


_LOG_REDACTION_MARK = "_safelink_redacting"


def install_log_redaction() -> None:
    """Redact every log record (message AND exception traceback) at creation time. Idempotent.

    Done in the record factory rather than a handler filter so it also covers handlers added later
    (uvicorn, pytest's caplog, a user's own logging config).
    """
    current = logging.getLogRecordFactory()
    if getattr(current, _LOG_REDACTION_MARK, False):
        return

    def factory(*args, **kwargs) -> logging.LogRecord:
        record = current(*args, **kwargs)
        try:
            message = record.getMessage()
        except Exception:
            message = str(record.msg)
        record.msg, record.args = redact_text(message), ()
        if record.exc_info and record.exc_info[0] is not None and not record.exc_text:
            try:
                record.exc_text = redact_text("".join(traceback.format_exception(*record.exc_info)).rstrip())
            except Exception:
                record.exc_text = "[exception details withheld]"
        return record

    setattr(factory, _LOG_REDACTION_MARK, True)
    logging.setLogRecordFactory(factory)


# --------------------------------------------------------------------------
# Rate limiting
# --------------------------------------------------------------------------
class RateLimiter:
    """Sliding-window limiter: at most ``limit`` hits per ``window`` seconds per key."""

    MAX_KEYS = 10_000

    def __init__(self, limit: int, window: float = 60.0, clock: Callable[[], float] = time.monotonic):
        self.limit = limit
        self.window = window
        self._clock = clock
        self._hits: dict[str, deque[float]] = {}
        self._lock = threading.Lock()

    def hit(self, key: str) -> Optional[int]:
        """Record a hit. Returns None if allowed, else the seconds to wait (Retry-After)."""
        now = self._clock()
        with self._lock:
            if len(self._hits) >= self.MAX_KEYS:
                self._purge(now)
            q = self._hits.setdefault(key, deque())
            while q and now - q[0] >= self.window:
                q.popleft()
            if len(q) >= self.limit:
                return max(1, int(self.window - (now - q[0])) + 1)
            q.append(now)
            return None

    def _purge(self, now: float) -> None:
        for k in [k for k, q in self._hits.items() if not q or now - q[-1] >= self.window]:
            del self._hits[k]
        if len(self._hits) >= self.MAX_KEYS:  # still full: drop everything rather than grow
            self._hits.clear()


# --------------------------------------------------------------------------
# Access guard (FastAPI dependencies)
# --------------------------------------------------------------------------
def _client_of(request: Request) -> str:
    return request.client.host if request.client else "unknown"


class AccessGuard:
    def __init__(self, settings: Settings):
        self.settings = settings
        self._api_limiter = RateLimiter(settings.rate_limit_per_minute)
        self._sandbox_limiter = RateLimiter(settings.sandbox_rate_limit_per_minute)
        self._owner_limiter = RateLimiter(settings.owner_rate_limit_per_minute)

    @staticmethod
    def _throttle(request: Request, limiter: RateLimiter) -> str:
        client = _client_of(request)
        wait = limiter.hit(client)  # rate-limit first so key / token guessing is throttled too
        if wait is not None:
            raise HTTPException(status_code=429, detail="Too many requests. Please slow down.",
                                headers={"Retry-After": str(wait)})
        return client

    def _authorize(self, request: Request, limiter: RateLimiter) -> None:
        client = self._throttle(request, limiter)
        if self.settings.public_web:
            return
        key = self.settings.api_key
        if key:
            supplied = request.headers.get("x-api-key", "")
            if not hmac.compare_digest(supplied.encode("utf-8"), key.encode("utf-8")):
                raise HTTPException(status_code=401, detail="Authentication required.")
            return

        if not self.settings.is_local:
            raise HTTPException(status_code=503, detail="Service is not configured.")
        if client not in LOOPBACK_CLIENTS:
            raise HTTPException(status_code=403, detail="Forbidden.")

    async def api(self, request: Request) -> None:
        self._authorize(request, self._api_limiter)

    async def sandbox(self, request: Request) -> None:
        self._authorize(request, self._sandbox_limiter)

    async def owner(self, request: Request) -> None:
        """Single-admin gate. Fails closed: 503 not configured, 401 no token sent, 403 wrong token."""
        client = self._throttle(request, self._owner_limiter)
        expected = self.settings.owner_token
        if not expected:
            raise HTTPException(status_code=503, detail="Owner access is not configured.")
        if self.settings.is_local and client not in LOOPBACK_CLIENTS:
            raise HTTPException(status_code=403, detail="Forbidden.")
        supplied = request.headers.get("x-owner-token")
        if not supplied:
            raise HTTPException(status_code=401, detail="Owner token required.")
        if not hmac.compare_digest(supplied.encode("utf-8"), expected.encode("utf-8")):
            raise HTTPException(status_code=403, detail="Forbidden.")


# --------------------------------------------------------------------------
# ASGI middleware
# --------------------------------------------------------------------------
UI_CSP = (b"default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data: blob:; "
          b"connect-src 'self'; font-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
API_CSP = b"default-src 'none'; frame-ancestors 'none'"


async def _send_json_error(send, status: int, detail: str, close: bool = False) -> None:
    body = ('{"detail":"%s"}' % detail).encode("ascii")
    headers = [(b"content-type", b"application/json"), (b"content-length", str(len(body)).encode())]
    if close:
        headers.append((b"connection", b"close"))
    await send({"type": "http.response.start", "status": status, "headers": headers})
    await send({"type": "http.response.body", "body": body})


class BodySizeLimitMiddleware:
    """Reject oversized request bodies with 413, by Content-Length and while streaming."""

    def __init__(self, app, settings: Settings):
        self.app = app
        self.settings = settings

    def _limit_for(self, path: str) -> int:
        if path in UPLOAD_ROUTES:
            return self.settings.max_upload_body_bytes
        if path in MESSAGE_ROUTES:
            return self.settings.max_message_body_bytes
        return self.settings.max_json_body_bytes

    @staticmethod
    async def _send_413(send) -> None:
        await _send_json_error(send, 413, "Request body is too large.", close=True)

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        limit = self._limit_for(scope.get("path", ""))
        declared = dict(scope.get("headers", [])).get(b"content-length")
        if declared is not None:
            try:
                too_big = int(declared) > limit
            except ValueError:
                too_big = True
            if too_big:
                await self._send_413(send)
                return

        received = 0
        overflow = False
        responded = False

        async def limited_receive():
            nonlocal received, overflow
            message = await receive()
            if message["type"] == "http.request":
                received += len(message.get("body", b""))
                if received > limit:
                    overflow = True
                    return {"type": "http.disconnect"}  # make the framework stop reading
            return message

        async def guarded_send(message):
            nonlocal responded
            if overflow:  # replace whatever the app tried to say with a clean 413
                if not responded:
                    responded = True
                    await self._send_413(send)
                return
            await send(message)

        try:
            await self.app(scope, limited_receive, guarded_send)
        except Exception:
            # Cutting the stream makes the framework raise (e.g. ClientDisconnect). If WE caused it,
            # answer with a clean 413; any other error is re-raised untouched.
            if not overflow:
                raise
        if overflow and not responded:
            responded = True
            await self._send_413(send)


class OriginHostGuardMiddleware:
    """Reject cross-origin browser requests and non-loopback Host headers unless public_web is enabled."""

    def __init__(
        self,
        app,
        settings: Settings | None = None,
        extra_origins=(),
        public_web: bool | None = None,
        check_host: bool | None = None,
        **kwargs,
    ):
        settings = settings or Settings.from_env()
        self.app = app
        all_origins = list(settings.cors_origins) + list(extra_origins or ())
        self.extra = {o.rstrip("/") for o in all_origins if o}
        effective_public_web = settings.public_web if public_web is None else bool(public_web)
        default_check_host = settings.is_local and not settings.api_key and not effective_public_web
        self.check_host = default_check_host if check_host is None else bool(check_host)
    @staticmethod
    def _header(scope, name: bytes) -> str:
        for key, value in scope.get("headers", []):
            if key == name:
                return value.decode("latin-1")
        return ""

    def _origin_allowed(self, origin: str, host: str, scheme: str) -> bool:
        if origin in self.extra or EXTENSION_ORIGIN_RE.match(origin):
            return True
        return bool(host) and origin == f"{scheme}://{host}"

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        host = self._header(scope, b"host")
        if self.check_host:
            hostname = host.rsplit(":", 1)[0] if not host.startswith("[") else host.split("]")[0] + "]"
            if hostname.lower() not in LOCAL_HOSTNAMES:
                await _send_json_error(send, 403, "Forbidden.")
                return
        origin = self._header(scope, b"origin")
        forwarded_proto = self._header(scope, b"x-forwarded-proto").split(",", 1)[0].strip().lower()
        effective_scheme = forwarded_proto if forwarded_proto in {"http", "https"} else scope.get("scheme", "http")
        if origin and not self._origin_allowed(origin, host, effective_scheme):
            await _send_json_error(send, 403, "Forbidden.")
            return
        await self.app(scope, receive, send)


class SecurityHeadersMiddleware:
    """Add conservative response headers to EVERY response (including errors).

    * Cache-Control: no-store (+ Pragma) - verdicts and uploads must never sit in a browser or proxy cache.
    * CSP: the web app gets a strict 'self'-only policy; API responses get default-src 'none'. The API policy is
      skipped while interactive docs are enabled (local development) because Swagger needs inline scripts.
    """

    def __init__(self, app, settings: Settings, ui_paths: Iterable[str] = ()):
        self.app = app
        self.api_csp = not settings.docs_enabled
        self.ui_paths = frozenset(ui_paths)

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        is_ui = scope.get("path", "") in self.ui_paths

        async def send_with_headers(message):
            if message["type"] == "http.response.start":
                drop = {b"server", b"cache-control", b"pragma"}
                headers = [(k, v) for k, v in message.get("headers", []) if k.lower() not in drop]
                headers += [
                    (b"x-content-type-options", b"nosniff"),
                    (b"x-frame-options", b"DENY"),
                    (b"referrer-policy", b"no-referrer"),
                    (b"cache-control", b"no-store"),
                    (b"pragma", b"no-cache"),
                    (b"permissions-policy", b"camera=(), microphone=(), geolocation=(), payment=(), usb=()"),
                    (b"cross-origin-opener-policy", b"same-origin"),
                    (b"cross-origin-resource-policy", b"same-origin"),
                ]
                if is_ui:
                    headers.append((b"content-security-policy", UI_CSP))
                elif self.api_csp:
                    headers.append((b"content-security-policy", API_CSP))
                message = {**message, "headers": headers}
            await send(message)

        await self.app(scope, receive, send_with_headers)


def install_middleware(app, settings: Settings, ui_paths: Iterable[str] = ()) -> None:
    """Attach all middleware in the right order. Starlette runs the LAST one added first (outermost):

        SecurityHeaders -> OriginHostGuard -> CORS -> BodySizeLimit -> routes
    so even a 403 / 413 reply carries the security headers.
    """
    from fastapi.middleware.cors import CORSMiddleware

    app.add_middleware(BodySizeLimitMiddleware, settings=settings)
    app.add_middleware(CORSMiddleware, allow_origins=list(settings.cors_origins),
                       allow_origin_regex=EXTENSION_ORIGIN_RE.pattern,
                       allow_methods=["GET", "POST"], allow_headers=["Content-Type", "X-API-Key", "X-Filename"],
                       allow_credentials=False, max_age=600)
    app.add_middleware(OriginHostGuardMiddleware, extra_origins=settings.cors_origins,
                       public_web=settings.public_web, check_host=settings.is_local)
    app.add_middleware(SecurityHeadersMiddleware, settings=settings, ui_paths=ui_paths)
