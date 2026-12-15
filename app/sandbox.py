"""sandbox.py - Phase 2: isolated runtime browser inspection (parent side).

How it works
------------
1. The API validates the URL and applies the SSRF rules (netguard) BEFORE anything starts.
2. A fresh Python subprocess (sandbox_worker.py) is launched with an allow-listed environment,
   so it cannot see SAFELINK_API_KEY or any other credential from the host.
3. The worker opens the page in a brand-new Chromium context (nothing shared between scans),
   re-checking every redirect hop and sub-resource, and blocking risky downloads.
4. The worker prints one JSON line. We validate it strictly (it is untrusted output), turn it
   into plain-English flags and a 0-100 score.
5. If the worker runs past WORKER_TIMEOUT_S its whole process group is killed.

Install the browser once:   pip install playwright && python -m playwright install chromium
"""
from __future__ import annotations

import json
import logging
import os
import re
import signal
import subprocess
import sys
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal, Optional
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field

from . import forensics
from .common import bait_flags, build_risk
from .netguard import InvalidURLError, NormalizedUrl, normalize_url
from .sandbox_policy import (
    MAX_CONCURRENT_SCANS, MAX_REQUESTS, MAX_WORKER_OUTPUT_BYTES, REPORT_PREFIX, WORKER_TIMEOUT_S,
    build_worker_env, check_request_url,
)
from .schemas import (
    BlockedRequest, DownloadAttempt, RedirectHop, RiskFlag, SandboxScanResponse, Severity,
)

logger = logging.getLogger("safelink.sandbox")

PROJECT_ROOT = Path(__file__).resolve().parent.parent
_slots = threading.BoundedSemaphore(MAX_CONCURRENT_SCANS)

__all__ = ["InvalidURLError", "SandboxBusy", "run_sandbox_scan", "build_worker_env", "check_request_url"]


class SandboxBusy(Exception):
    """All sandbox slots are in use."""


class WorkerReport(BaseModel):
    """Strict schema for the worker's (untrusted) output."""

    model_config = ConfigDict(extra="ignore")

    status: Literal["completed", "blocked", "timeout", "error", "unavailable"]
    error: Optional[str] = Field(None, max_length=300)
    final_url: str = Field(max_length=2048)
    page_title: Optional[str] = Field(None, max_length=200)
    text_excerpt: str = Field("", max_length=4000)
    navigation_chain: list[RedirectHop] = Field(default_factory=list, max_length=20)
    requests_made: int = Field(0, ge=0, le=MAX_REQUESTS)
    external_hosts: list[str] = Field(default_factory=list, max_length=30)
    blocked_requests: list[BlockedRequest] = Field(default_factory=list, max_length=25)
    downloads: list[DownloadAttempt] = Field(default_factory=list, max_length=10)
    has_password_field: bool = False
    form_actions: list[str] = Field(default_factory=list, max_length=20)
    meta_refresh: bool = False
    chromium_sandbox: Optional[bool] = None


def _failure(url: str, status: str, message: str) -> WorkerReport:
    return WorkerReport(status=status, error=message, final_url=url[:2048])


# --------------------------------------------------------------------------
# Running the worker process
# --------------------------------------------------------------------------
def _kill_tree(proc: subprocess.Popen) -> None:
    try:
        if os.name == "posix":
            os.killpg(proc.pid, signal.SIGKILL)
        else:
            subprocess.run(["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                           capture_output=True, timeout=10, check=False)
    except (ProcessLookupError, PermissionError, OSError, subprocess.SubprocessError):
        try:
            proc.kill()
        except OSError:
            pass


def _run_worker(url: str) -> WorkerReport:
    cmd = [sys.executable, "-E", "-m", "app.sandbox_worker", url]
    kwargs: dict = dict(stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                        cwd=str(PROJECT_ROOT), env=build_worker_env())
    if os.name == "posix":
        kwargs["start_new_session"] = True
    else:
        kwargs["creationflags"] = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)

    try:
        proc = subprocess.Popen(cmd, **kwargs)
    except OSError:
        logger.exception("could not start sandbox worker")
        return _failure(url, "error", "The sandbox could not be started.")

    try:
        out, err = proc.communicate(timeout=WORKER_TIMEOUT_S)
    except subprocess.TimeoutExpired:
        _kill_tree(proc)
        try:
            proc.communicate(timeout=5)
        except subprocess.SubprocessError:
            pass
        return _failure(url, "timeout", "The inspection took too long and was stopped.")

    if err:
        logger.debug("sandbox worker stderr: %s", err[:500].decode("utf-8", "replace"))
    if len(out) > MAX_WORKER_OUTPUT_BYTES:
        return _failure(url, "error", "The sandbox returned an unexpectedly large result and it was discarded.")

    for line in reversed(out.decode("utf-8", "replace").splitlines()):
        if line.startswith(REPORT_PREFIX):
            try:
                return WorkerReport.model_validate(json.loads(line[len(REPORT_PREFIX):]))
            except (ValueError, TypeError):
                break
    return _failure(url, "error", "The sandbox did not return a usable result.")


# --------------------------------------------------------------------------
# Turning observations into flags
# --------------------------------------------------------------------------
_PIN_RE = re.compile(r"\b(upi\s*pin|atm\s*pin|cvv|card\s*number|debit\s*card|net\s*banking\s*password)\b", re.IGNORECASE)


def _flag(code: str, sev: Severity, message: str, points: int) -> RiskFlag:
    return RiskFlag(code=code, severity=sev, message=message, points=points)


def cross_domain_actions(final_url: str, actions: list[str]) -> list[str]:
    """Form targets that send data to a different registered domain than the page itself."""
    page_reg = forensics.inspect_naming(urlsplit(final_url).hostname or "").registered
    result: list[str] = []
    for action in actions:
        parts = urlsplit(action)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            continue  # relative / empty / javascript: -> stays on the same site
        reg = forensics.inspect_naming(parts.hostname.lower()).registered
        if reg and reg != page_reg and parts.hostname not in result:
            result.append(parts.hostname)
    return result[:10]


def build_flags(start: NormalizedUrl, report: WorkerReport, cross_forms: list[str]) -> list[RiskFlag]:
    flags: list[RiskFlag] = []
    reasons = {b.reason for b in report.blocked_requests}

    if "internal_address" in reasons:
        flags.append(_flag("INTERNAL_ADDRESS", Severity.HIGH,
                           "The page tried to reach a private/internal network address. It was blocked.", 45))
    if report.downloads or "risky_download" in reasons:
        detail = report.downloads[0].reason if report.downloads else "a risky file type"
        flags.append(_flag("RISKY_DOWNLOAD", Severity.CRITICAL,
                           f"The link tries to deliver an installable program ({detail}). Fake 'bank' or 'KYC' "
                           "apps (.apk) are the most common way UPI malware reaches phones. It was blocked.", 45))
    if report.status == "timeout":
        flags.append(_flag("SANDBOX_TIMEOUT", Severity.LOW, "The page did not finish loading in the sandbox.", 5))
    if report.status in ("error", "unavailable"):
        flags.append(_flag("SANDBOX_UNAVAILABLE", Severity.INFO,
                           report.error or "The browser inspection could not run.", 0))

    if report.status in ("completed", "timeout"):
        if report.has_password_field:
            flags.append(_flag("PASSWORD_FIELD", Severity.MEDIUM,
                               "The page asks for a password. Only type one into a site you reached yourself.", 10))
        if cross_forms:
            flags.append(_flag("CROSS_DOMAIN_FORM", Severity.HIGH,
                               "A form on this page sends what you type to a different website ("
                               + ", ".join(cross_forms[:3]) + ").", 20))
        if report.meta_refresh:
            flags.append(_flag("META_REFRESH", Severity.LOW, "The page automatically redirects you elsewhere.", 5))
        if _PIN_RE.search(report.text_excerpt):
            flags.append(_flag("SENSITIVE_DATA_REQUEST", Severity.HIGH,
                               "The page asks for a UPI PIN, card or CVV details. Genuine sites never ask for your "
                               "UPI PIN - you only enter it inside your own UPI app when SENDING money.", 22))
        flags.extend(bait_flags({"page text": report.text_excerpt}))

        start_reg = forensics.inspect_naming(start.host).registered
        final_reg = forensics.inspect_naming(urlsplit(report.final_url).hostname or "").registered
        if start_reg and final_reg and start_reg != final_reg and not forensics.is_shortener(start.host):
            flags.append(_flag("SANDBOX_REDIRECTED", Severity.LOW,
                               f"The page ended up on a different site ({urlsplit(report.final_url).hostname}).", 5))
    return flags


# --------------------------------------------------------------------------
# Public entry point
# --------------------------------------------------------------------------
def run_sandbox_scan(raw_url: str, *, static_scan: bool = True) -> SandboxScanResponse:
    """Inspect ``raw_url`` in the isolated browser. Raises InvalidURLError / SandboxBusy."""
    start = normalize_url(raw_url)

    early = check_request_url(start.url)  # SSRF / risky-file check before any process starts
    if early in ("internal_address", "risky_download", "bad_scheme", "invalid_url"):
        report = _failure(start.url, "blocked", "The address was blocked before any browser was started.")
        report.blocked_requests.append(BlockedRequest(url=start.url[:500], reason=early))
    else:
        if not _slots.acquire(blocking=False):
            raise SandboxBusy()
        try:
            report = _run_worker(start.url)
        finally:
            _slots.release()

    if report.chromium_sandbox is False:
        logger.warning("Chromium ran WITHOUT its OS sandbox (root/container?). Prefer a non-root user.")

    cross = cross_domain_actions(report.final_url, report.form_actions)
    flags = build_flags(start, report, cross)

    static = None
    internal = any(b.reason == "internal_address" for b in report.blocked_requests)
    if static_scan and not internal:
        try:
            static = forensics.scan_url(start.url, expand=False)
            flags.extend(f for f in static.risk.flags if f.code != "NO_RED_FLAGS")
        except Exception:  # static checks are a bonus; never fail the scan because of them
            logger.exception("static scan failed inside sandbox")

    return SandboxScanResponse(
        input_url=raw_url.strip()[:2048],
        final_url=report.final_url,
        status=report.status,
        error=report.error,
        page_title=report.page_title,
        navigation_chain=report.navigation_chain,
        requests_made=report.requests_made,
        external_hosts=report.external_hosts,
        blocked_requests=report.blocked_requests,
        downloads=report.downloads,
        has_password_field=report.has_password_field,
        cross_domain_form_actions=cross,
        meta_refresh=report.meta_refresh,
        chromium_sandbox=report.chromium_sandbox,
        static_scan=static,
        risk=build_risk(flags),
        scanned_at=datetime.now(timezone.utc),
    )
