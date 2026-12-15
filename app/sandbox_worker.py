"""sandbox_worker.py - runs INSIDE a separate, locked-down subprocess.

    python -E -s -m app.sandbox_worker <url>

It drives a fresh, throw-away Chromium context, then prints exactly one line:
    SAFELINK_REPORT:{json}

Safety properties
* Started by sandbox.py with an allow-listed environment (no API keys / credentials).
* Every request - first URL, each redirect hop, each sub-resource - passes check_request_url().
* Downloads are never saved (accept_downloads=False) and risky file types are blocked + reported.
* File/other schemes, service workers, permissions and WebSockets are denied.
* The parent kills this whole process if it runs past WORKER_TIMEOUT_S.
"""
from __future__ import annotations

import json
import os
import sys
from typing import Any
from urllib.parse import urlsplit

from .netguard import (
    DnsResolutionError, InvalidURLError, UnsafeTargetError, assert_public_host, is_public_ip, normalize_url,
)
from .sandbox_policy import (
    MAX_REQUESTS, NAV_TIMEOUT_MS, REPORT_PREFIX, SETTLE_MS, TEXT_EXCERPT_CHARS,
    build_worker_env, check_request_url, classify_response,
)

CHROMIUM_ARGS = [
    "--disable-dev-shm-usage", "--disable-extensions", "--disable-sync", "--mute-audio",
    "--disable-background-networking", "--no-first-run", "--no-default-browser-check",
    "--disable-component-update", "--disable-domain-reliability",
    "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",   # no LAN IP leaks / scans via WebRTC
]
SKIPPED_RESOURCE_TYPES = {"image", "media", "font"}   # not needed for forensics; saves bandwidth

PAGE_SCRIPT = """() => ({
  title: (document.title || '').slice(0, 200),
  hasPassword: !!document.querySelector('input[type=password]'),
  formActions: Array.from(document.forms).slice(0, 20).map(f => (f.action || '').slice(0, 500)),
  metaRefresh: !!document.querySelector('meta[http-equiv="refresh" i]'),
  text: ((document.body && document.body.innerText) || '').slice(0, %d)
})""" % TEXT_EXCERPT_CHARS

BLOCK_REASON_MAP = {
    "internal_address": "internal_address", "risky_download": "risky_download", "bad_scheme": "bad_scheme",
    "dns_failure": "dns_failure", "invalid_url": "invalid_url",
}


def _empty(url: str, status: str, error: str | None = None) -> dict[str, Any]:
    return {
        "status": status, "error": error, "final_url": url, "page_title": None, "text_excerpt": "",
        "navigation_chain": [], "requests_made": 0, "external_hosts": [], "blocked_requests": [],
        "downloads": [], "has_password_field": False, "form_actions": [], "meta_refresh": False,
        "chromium_sandbox": None,
    }


def run(url: str) -> dict[str, Any]:
    resolver_cache: dict[tuple[str, int], Exception | None] = {}

    def cached_resolver(host: str, port: int):
        """Same SSRF rule as everywhere else, but each host is only resolved once per scan."""
        key = (host, port)
        if key not in resolver_cache:
            try:
                assert_public_host(host, port)
                resolver_cache[key] = None
            except (UnsafeTargetError, DnsResolutionError) as exc:
                resolver_cache[key] = exc
        outcome = resolver_cache[key]
        if outcome is not None:
            raise outcome
        return []

    def verdict_for(request_url: str) -> str | None:
        return check_request_url(request_url, resolver=cached_resolver)

    try:
        start = normalize_url(url)
    except InvalidURLError as exc:
        return _empty(url, "error", f"Invalid URL: {exc}")

    first_problem = verdict_for(start.url)
    if first_problem:
        report = _empty(start.url, "blocked", "The address was blocked before any browser was started.")
        report["blocked_requests"].append({"url": start.url[:500], "reason": BLOCK_REASON_MAP[first_problem]})
        return report

    try:
        from playwright.sync_api import Error as PlaywrightError
        from playwright.sync_api import TimeoutError as PlaywrightTimeout
        from playwright.sync_api import sync_playwright
    except ImportError:
        return _empty(start.url, "unavailable",
                      "Playwright is not installed. Run: pip install playwright && python -m playwright install chromium")

    report = _empty(start.url, "completed")
    seen_hosts: set[str] = set()
    host_verdicts: dict[str, str | None] = {}
    counter = {"n": 0}
    violations: list[str] = []

    def note_block(request_url: str, reason: str) -> None:
        if len(report["blocked_requests"]) < 25:
            report["blocked_requests"].append({"url": request_url[:500], "reason": reason})

    with sync_playwright() as pw:
        env = build_worker_env()
        browser = None
        sandboxed = True
        try:
            try:
                browser = pw.chromium.launch(headless=True, args=CHROMIUM_ARGS, env=env, chromium_sandbox=True)
            except PlaywrightError:
                sandboxed = False  # e.g. running as root / no user namespaces: record it, do not hide it
                browser = pw.chromium.launch(headless=True, args=CHROMIUM_ARGS, env=env, chromium_sandbox=False)
            report["chromium_sandbox"] = sandboxed

            context = browser.new_context(
                accept_downloads=False, ignore_https_errors=True, service_workers="block",
                permissions=[], viewport={"width": 1280, "height": 800}, locale="en-IN",
            )
            context.set_default_timeout(NAV_TIMEOUT_MS)
            page = context.new_page()

            def on_route(route, request):
                counter["n"] += 1
                request_url = request.url
                if counter["n"] > MAX_REQUESTS:
                    note_block(request_url, "request_limit")
                    route.abort("blockedbyclient")
                    return
                reason = verdict_for(request_url)
                if reason:
                    note_block(request_url, BLOCK_REASON_MAP[reason])
                    if reason == "risky_download":
                        report["downloads"].append({"url": request_url[:500], "filename": None,
                                                    "reason": "blocked: link points to a risky file type"})
                    route.abort("blockedbyclient")
                    return
                if request.resource_type in SKIPPED_RESOURCE_TYPES:
                    route.abort("blockedbyclient")
                    return
                if request.is_navigation_request() and request.frame == page.main_frame:
                    if len(report["navigation_chain"]) < 20:
                        report["navigation_chain"].append({"url": request_url[:500], "status_code": None, "note": None})
                seen_hosts.add((urlsplit(request_url).hostname or "").lower())
                route.continue_()

            def on_response(response):
                try:  # defence in depth against DNS rebinding: where did the socket really go?
                    addr = response.server_addr()
                    if addr and not is_public_ip(addr["ipAddress"]):
                        violations.append(response.url)
                        note_block(response.url, "internal_address")
                except Exception:
                    pass
                reason = classify_response(response.url, response.headers.get("content-type"),
                                           response.headers.get("content-disposition"))
                if reason and len(report["downloads"]) < 10:
                    report["downloads"].append({"url": response.url[:500], "filename": None, "reason": reason})

            def on_download(download):
                if len(report["downloads"]) < 10:
                    report["downloads"].append({"url": download.url[:500],
                                                "filename": (download.suggested_filename or "")[:120] or None,
                                                "reason": "page tried to start a file download (cancelled)"})
                try:
                    download.cancel()
                except Exception:
                    pass

            context.route("**/*", on_route)
            if hasattr(context, "route_web_socket"):
                try:
                    context.route_web_socket("**/*", lambda ws: ws.close())
                except Exception:
                    pass
            page.on("response", on_response)
            page.on("download", on_download)

            try:
                page.goto(start.url, wait_until="domcontentloaded", timeout=NAV_TIMEOUT_MS)
                page.wait_for_timeout(SETTLE_MS)
            except PlaywrightTimeout:
                report["status"] = "timeout"
                report["error"] = "The page did not finish loading in time."
            except PlaywrightError as exc:
                # blocked/aborted navigations land here; that is expected for blocked URLs and downloads
                if not report["blocked_requests"] and not report["downloads"]:
                    report["status"] = "error"
                    report["error"] = f"The page could not be opened ({type(exc).__name__})."

            try:
                final_url = page.url
                if final_url.startswith(("http://", "https://")):
                    report["final_url"] = final_url[:2048]
                info = page.evaluate(PAGE_SCRIPT)
                report["page_title"] = info.get("title") or None
                report["text_excerpt"] = info.get("text") or ""
                report["has_password_field"] = bool(info.get("hasPassword"))
                report["form_actions"] = [a for a in info.get("formActions", []) if isinstance(a, str)]
                report["meta_refresh"] = bool(info.get("metaRefresh"))
            except PlaywrightError:
                pass  # page may be blank/closed after a blocked navigation

            report["requests_made"] = min(counter["n"], MAX_REQUESTS)
            report["external_hosts"] = sorted(h for h in seen_hosts if h)[:30]
            if violations or any(b["reason"] == "internal_address" for b in report["blocked_requests"]):
                if report["status"] == "completed":
                    report["status"] = "blocked"
                    report["error"] = "A request to a private/internal address was blocked."
            elif any(b["reason"] == "risky_download" for b in report["blocked_requests"]) and not report["page_title"]:
                report["status"] = "blocked"
                report["error"] = "The link leads to a risky file download that was blocked."
            context.close()
        except PlaywrightError as exc:
            report["status"] = "unavailable" if "Executable doesn't exist" in str(exc) else "error"
            report["error"] = ("Chromium is not installed. Run: python -m playwright install chromium"
                               if report["status"] == "unavailable" else f"Browser error ({type(exc).__name__}).")
        finally:
            if browser is not None:
                try:
                    browser.close()
                except Exception:
                    pass
    return report


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print("usage: python -m app.sandbox_worker <url>", file=sys.stderr)
        return 2
    try:
        report = run(argv[1])
    except Exception as exc:  # last-resort: never dump a traceback to the parent
        report = _empty(argv[1], "error", f"Sandbox worker failed ({type(exc).__name__}).")
    sys.stdout.write(REPORT_PREFIX + json.dumps(report) + "\n")
    sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
