"""sandbox_policy.py - the rules for the Phase 2 browser sandbox (stdlib + netguard only).

Kept separate from the Playwright worker so the rules can be unit-tested without a browser.
"""
from __future__ import annotations

import os
import re
from typing import Callable, Optional
from urllib.parse import unquote, urlsplit

from .netguard import DnsResolutionError, InvalidURLError, UnsafeTargetError, assert_public_host, normalize_url

# --- limits ----------------------------------------------------------------
NAV_TIMEOUT_MS = 12_000          # page.goto timeout
SETTLE_MS = 1_500                # wait after load to catch JavaScript redirects
MAX_REQUESTS = 120               # total network requests one scan may make
WORKER_TIMEOUT_S = 35            # hard wall-clock kill for the whole worker process
MAX_WORKER_OUTPUT_BYTES = 256 * 1024
MAX_CONCURRENT_SCANS = 2
TEXT_EXCERPT_CHARS = 4000
REPORT_PREFIX = "SAFELINK_REPORT:"

# --- risky downloads -------------------------------------------------------
RISKY_EXTENSIONS = frozenset({
    ".apk", ".exe", ".msi", ".bat", ".ps1", ".scr", ".jar",       # required list
    ".apks", ".xapk", ".cmd", ".vbs", ".msix", ".dll", ".pif", ".lnk",  # extras
})
RISKY_CONTENT_TYPES = frozenset({
    "application/vnd.android.package-archive", "application/x-msdownload", "application/x-msdos-program",
    "application/x-msi", "application/x-dosexec", "application/java-archive", "application/x-bat",
    "application/x-sh", "application/x-executable", "application/vnd.microsoft.portable-executable",
})
_EXT_ALT = "|".join(sorted((e[1:] for e in RISKY_EXTENSIONS), key=len, reverse=True))
# an extension counts only at the end of a path segment / query value ("app.apk", "?f=app.apk&x=1")
_EXT_RE = re.compile(rf"\.({_EXT_ALT})(?=[.\s]*(?:$|[?&#;=/\"']))", re.IGNORECASE)
_FILENAME_RE = re.compile(r"filename\*?=(?:UTF-8'')?\"?([^\";]+)", re.IGNORECASE)

# --- environment handed to the worker / browser ---------------------------
_ENV_ALLOW = (
    "PATH", "SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT", "TEMP", "TMP", "TMPDIR", "HOME",
    "USERPROFILE", "LOCALAPPDATA", "PLAYWRIGHT_BROWSERS_PATH", "LANG", "LC_ALL",
)
_SECRET_NAME_RE = re.compile(r"(KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL|AUTH|COOKIE|SESSION|AWS_|AZURE_|GCP_|GOOGLE_|SAFELINK_)", re.IGNORECASE)


def build_worker_env(source: Optional[dict[str, str]] = None) -> dict[str, str]:
    """Allow-list environment for the sandbox worker. Host secrets never pass through."""
    source = os.environ if source is None else source
    wanted = {name.upper() for name in _ENV_ALLOW}
    env: dict[str, str] = {}
    for name, value in source.items():
        if name.upper() in wanted and not _SECRET_NAME_RE.search(name):
            env[name] = value
    env["PYTHONIOENCODING"] = "utf-8"
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return env


# --- request / download checks --------------------------------------------
def risky_extension_in(url_or_name: str) -> Optional[str]:
    """Return the risky extension (e.g. '.apk') found in a URL or file name, else None."""
    decoded = unquote(unquote(url_or_name or ""))  # double-decode: %252eapk tricks
    match = _EXT_RE.search(decoded)
    return "." + match.group(1).lower() if match else None


def classify_response(url: str, content_type: Optional[str], content_disposition: Optional[str]) -> Optional[str]:
    """Return a human-readable reason if a response looks like a risky download, else None."""
    ctype = (content_type or "").split(";", 1)[0].strip().lower()
    if ctype in RISKY_CONTENT_TYPES:
        return f"server sends an installable/executable file ({ctype})"
    if content_disposition:
        match = _FILENAME_RE.search(content_disposition)
        if match:
            ext = risky_extension_in(match.group(1).strip())
            if ext:
                return f"server forces download of a '{ext}' file"
    ext = risky_extension_in(urlsplit(url).path)
    if ext:
        return f"link points to a '{ext}' file"
    return None


Resolver = Callable[[str, int], list]


def check_request_url(url: str, resolver: Resolver = assert_public_host) -> Optional[str]:
    """Decide whether the sandbox may request ``url``.

    Returns None if allowed, otherwise one of:
    'bad_scheme', 'invalid_url', 'internal_address', 'dns_failure', 'risky_download'.
    Applied to the first URL AND to every redirect hop and sub-resource.
    """
    scheme = urlsplit(url).scheme.lower()
    if scheme not in ("http", "https"):
        return "bad_scheme"
    try:
        nav = normalize_url(url)
    except InvalidURLError:
        return "invalid_url"
    parts = urlsplit(url)  # look at path + query only: the HOST name (example.com) is not a file name
    if risky_extension_in(parts.path + ("?" + parts.query if parts.query else "")):
        return "risky_download"
    try:
        resolver(nav.host, nav.port or (443 if nav.scheme == "https" else 80))
    except UnsafeTargetError:
        return "internal_address"
    except DnsResolutionError:
        return "dns_failure"
    return None
