"""url_analyzer.py - link analysis = Phase 1 forensics + static extraction of NESTED links.

Many scam links hide their real target inside another link:

    https://trusted-site.example/redirect?url=https://evil.example/login      (open redirect)
    https://proxy.example/go/https://evil.example/login                         (proxy path)
    https://example.com/out?u=%68%74%74%70%3a%2f%2f127.0.0.1/                   (encoded, internal)

``extract_nested_targets`` finds those inner links WITHOUT any network call (max depth 2, max 5 targets),
``analyze_url`` scans the outer link with ``forensics.scan_url`` and then folds what the inner links reveal
into the same risk assessment. Benign values such as ``?next=/dashboard`` are ignored.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Optional
from urllib.parse import parse_qsl, urlsplit

from .. import forensics, triage
from ..common import build_risk
from ..netguard import InvalidURLError, NormalizedUrl, bounded_unquote, is_ip, is_public_ip, normalize_url
from ..schemas import RiskFlag, Severity, UrlScanResponse

MAX_DEPTH = 2
MAX_TARGETS = 5
MAX_QUERY_PAIRS = 60
MAX_URL_CHARS = 4096

REDIRECT_PARAMS = frozenset({
    "url", "u", "next", "target", "dest", "destination", "redir", "redirect", "redirect_uri", "redirect_url",
    "returnurl", "return_url", "return", "returnto", "return_to", "goto", "go", "out", "proxy", "to", "link",
    "continue", "forward", "q", "r", "uri", "href", "location", "callback", "path",
})
# inner links that deserve an explicit INTERNAL_ADDRESS flag even though we never contact them
_LOCAL_NAMES = ("localhost", ".localhost", ".local", ".internal", ".lan", ".intranet", ".corp", ".home.arpa")

_SCHEME_RE = re.compile(r"^(?:https?:)?//", re.IGNORECASE)
_BARE_IPV4_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}(?::\d{1,5})?(?:[/?#].*)?$")
_PATH_EMBED_RE = re.compile(r"(?i)(?<![A-Za-z0-9])(https?):/{1,2}(?=[^/\s])")

# inner flags worth surfacing on the OUTER link (codes are kept so triage can classify them)
PROPAGATED = frozenset({
    "SUBDOMAIN_BRAND_SPOOF", "BRAND_IMPERSONATION", "TYPOSQUAT", "HOMOGLYPH_OR_IDN_RISK", "URL_USERINFO",
    "URL_ENCODING_OBFUSCATION", "SENSITIVE_ACTION_TOKEN", "SUSPICIOUS_TLD", "PHISHING_WORDS_IN_HOST",
    "IP_ADDRESS_HOST", "BAIT_KEYWORD", "SHORTENED_URL", "SHORTLINK_UNRESOLVED",
})


@dataclass(frozen=True)
class NestedTarget:
    url: str          # absolute http(s) URL of the hidden link
    depth: int        # 1 = inside the scanned link, 2 = inside a hidden link
    via: str          # where it was found, e.g. "query parameter 'url'" or "the path"


def _candidate_from_value(name: str, raw_value: str) -> Optional[str]:
    """Return an absolute URL if this query value carries a link, else None."""
    value, _ = bounded_unquote(raw_value.strip())
    value = value.strip().strip("'\"")
    if not value or len(value) > MAX_URL_CHARS:
        return None
    if _SCHEME_RE.match(value):
        return "https:" + value if value.startswith("//") else value
    if name.lower() in REDIRECT_PARAMS and _BARE_IPV4_RE.match(value):
        return "http://" + value               # ?url=169.254.169.254/latest/meta-data
    return None


def _candidates_in(url: str) -> list[tuple[str, str]]:
    """All (hidden_url, where_found) pairs directly inside ``url`` (no recursion)."""
    out: list[tuple[str, str]] = []
    parts = urlsplit(url)

    for name, value in parse_qsl(parts.query, keep_blank_values=False, max_num_fields=MAX_QUERY_PAIRS)[:MAX_QUERY_PAIRS]:
        found = _candidate_from_value(name, value)
        if found:
            out.append((found, f"the '{name[:30]}' part of the link"))

    path, _ = bounded_unquote(parts.path)
    match = _PATH_EMBED_RE.search(path)
    if match:
        tail = path[match.start():]
        embedded = re.sub(r"^(?i:https?):/{1,2}", lambda m: m.group(0).split(":")[0].lower() + "://", tail)
        if parts.query:
            embedded += "?" + parts.query
        out.append((embedded, "the path of the link"))
    return out


def _clean(target: str) -> Optional[NormalizedUrl]:
    try:
        return normalize_url(target)
    except InvalidURLError:
        return None


def _looks_internal_name(url: str) -> bool:
    host = (urlsplit(url).hostname or "").lower().rstrip(".")
    return bool(host) and (host == "localhost" or any(host.endswith(s) for s in _LOCAL_NAMES if s != "localhost"))


def extract_nested_targets(url: str, max_depth: int = MAX_DEPTH, max_targets: int = MAX_TARGETS) -> list[NestedTarget]:
    """Breadth-first, bounded, offline extraction of links hidden inside ``url``."""
    found: list[NestedTarget] = []
    seen = {url}
    frontier = [url]
    for depth in range(1, max(0, max_depth) + 1):
        next_frontier: list[str] = []
        for current in frontier:
            for candidate, via in _candidates_in(current):
                if len(found) >= max_targets:
                    return found
                nu = _clean(candidate)
                if nu is not None:
                    key = nu.url
                elif _looks_internal_name(candidate):
                    key = candidate                       # localhost & friends are rejected by normalize_url; keep for flagging
                else:
                    continue
                if key in seen:
                    continue
                seen.add(key)
                found.append(NestedTarget(key, depth, via))
                next_frontier.append(key)
        frontier = next_frontier
        if not frontier:
            break
    return found


def _flag(code: str, severity: Severity, message: str, points: int) -> RiskFlag:
    return RiskFlag(code=code, severity=severity, message=message, points=points)


def _registered(host: str) -> str:
    try:
        return forensics.inspect_naming(host).registered or host
    except Exception:
        return host


def inner_findings(outer_url: str, targets: list[NestedTarget]) -> tuple[list[RiskFlag], list[str]]:
    """Static (no network) flags for hidden links, plus the hosts that differ from ``outer_url``'s site."""
    outer_host = urlsplit(outer_url).hostname or ""
    outer_reg = _registered(outer_host) if outer_host else ""
    flags: list[RiskFlag] = []
    other_hosts: list[str] = []

    for t in targets:
        host = (urlsplit(t.url).hostname or "").lower().rstrip(".")
        if (is_ip(host) and not is_public_ip(host)) or _looks_internal_name(t.url):
            flags.append(_flag(
                "INTERNAL_ADDRESS", Severity.HIGH,
                f"A link hidden inside {t.via} points to a private/internal network address ({host or 'internal host'}). "
                "We did not contact it.", 45))
            other_hosts.append(host or "internal host")
            continue
        if not host:
            continue
        if _registered(host) != outer_reg:
            other_hosts.append(host)
        try:
            inner = forensics.scan_url(t.url, expand=False, check_whois=False, check_ssl=False)   # static: no network
        except Exception:
            continue
        for f in inner.risk.flags:
            if f.code in PROPAGATED and f.points > 0:
                flags.append(RiskFlag(code=f.code, severity=f.severity,
                                      message=f"Inside the hidden link to {host}: {f.message}", points=f.points))
    return flags, other_hosts


def nested_flags(outer_url: str, targets: list[NestedTarget]) -> list[RiskFlag]:
    """All flags caused by links hidden inside ``outer_url``, including NESTED_REDIRECT_URL itself."""
    if not targets:
        return []
    flags, other_hosts = inner_findings(outer_url, targets)
    where = targets[0].via
    if other_hosts:
        shown = ", ".join(dict.fromkeys(other_hosts[:2]))
        flags.append(_flag(
            "NESTED_REDIRECT_URL", Severity.MEDIUM,
            f"This link carries another web address inside {where} and sends you on to a different site ({shown}). "
            "Open-redirect and proxy links are used to make a scam look like it comes from a trusted site.", 22))
    else:
        flags.append(_flag(
            "NESTED_REDIRECT_URL", Severity.LOW,
            f"This link carries another address of its own site inside {where}.", 8))
    return flags


def analyze_url(raw_url: str, *, expand: bool = True, check_whois: bool = True, check_ssl: bool = True,
                with_triage: bool = True) -> UrlScanResponse:
    """Full link check: forensics + nested-link extraction + plain-English triage.

    Raises ``forensics.InvalidURLError`` for unusable input. The Phase 3 rule is kept: triage is attached AFTER
    scoring and never changes the score; the nested-link flags are part of scoring (they are real findings).
    """
    scan = forensics.scan_url(raw_url, expand=expand, check_whois=check_whois, check_ssl=check_ssl)

    seen: dict[str, None] = {}
    for candidate in (scan.normalized_url, scan.final_url):
        seen[candidate] = None
    targets: list[NestedTarget] = []
    for candidate in seen:
        for t in extract_nested_targets(candidate):
            if t.url not in {x.url for x in targets} and len(targets) < MAX_TARGETS:
                targets.append(t)

    extra = nested_flags(scan.final_url, targets)
    if extra:
        scan.risk = build_risk([f for f in scan.risk.flags if f.code != "NO_RED_FLAGS"] + extra)
    if with_triage:
        scan.triage = triage.triage_url(scan)
    return scan
