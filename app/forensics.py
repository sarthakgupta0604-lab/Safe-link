"""forensics.py - safe URL expansion, WHOIS age, TLS inspection and static domain checks.

Safety notes
------------
* Every outbound request (HTTP hop, TLS handshake) first resolves the host and refuses
  private / loopback / link-local / reserved addresses (SSRF guard).
* Redirects are followed manually, one validated hop at a time; response bodies are never read.
* TLS inspection connects to the already-validated IP, so a DNS answer cannot change between
  the check and the connection. For HTTP hops the connected peer address is re-checked after
  the response headers arrive (defence in depth against DNS rebinding).
"""
from __future__ import annotations

import ipaddress
import logging
import re
import socket
import ssl
import unicodedata
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FutureTimeout
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Optional
from urllib.parse import urljoin, urlsplit, urlunsplit

import httpx
from rapidfuzz.distance import Levenshtein

from .common import bait_flags, build_risk
from .netguard import (  # shared, stdlib-only guard (also used by the browser sandbox)
    MAX_URL_LENGTH,
    DnsResolutionError,
    InvalidURLError,
    NormalizedUrl,
    UnsafeTargetError,
    assert_public_host,
    bounded_unquote,
    is_ip as _is_ip,
    is_public_ip as _is_public_ip,
    normalize_url,
)
from .schemas import DomainInfo, RedirectHop, RiskFlag, Severity, SslInfo, UrlScanResponse

logger = logging.getLogger("safelink.forensics")

try:
    import whois as _whois

    if not hasattr(_whois, "whois"):  # the unrelated "whois" package was installed instead
        logger.warning("Wrong 'whois' package installed; install python-whois instead.")
        _whois = None
except ImportError:  # pragma: no cover - environment dependent
    _whois = None

try:
    import idna as _idna            # IDNA 2008 (same library httpx uses)
except ImportError:  # pragma: no cover
    _idna = None

try:
    from dateutil import parser as _dateparser
except ImportError:  # pragma: no cover
    _dateparser = None

try:
    import tldextract

    _EXTRACT = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)  # bundled snapshot only
except Exception:  # pragma: no cover
    _EXTRACT = None

try:
    from cryptography import x509
    from cryptography.x509.oid import NameOID

    _HAS_CRYPTO = True
except ImportError:  # pragma: no cover
    _HAS_CRYPTO = False

# --------------------------------------------------------------------------
# Tunables
# --------------------------------------------------------------------------
MAX_REDIRECTS = 5
HTTP_TIMEOUT = 5.0
HTTP_CONNECT_TIMEOUT = 3.0
WHOIS_TIMEOUT = 8.0
TLS_TIMEOUT = 5.0
USER_AGENT = "SafeLink-Scanner/0.1 (+link safety check)"
REDIRECT_CODES = {301, 302, 303, 307, 308}

SHORTENERS = frozenset({
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "v.gd", "cutt.ly", "rb.gy", "ow.ly",
    "shorturl.at", "tiny.cc", "buff.ly", "rebrand.ly", "bit.do", "s.id", "lnkd.in", "t.ly",
    "u.to", "qr.net", "clck.ru", "shorte.st", "adf.ly", "bl.ink", "short.io", "trib.al",
    "soo.gd", "x.co", "tr.im", "mcaf.ee", "kutt.it", "chilp.it", "link.tl", "wp.me",
    "amzn.to", "fb.me", "youtu.be", "l.ead.me", "linktr.ee",
})

SUSPICIOUS_TLDS = frozenset({
    "zip", "mov", "xyz", "top", "tk", "ml", "ga", "cf", "gq", "click", "link", "support",
    "loan", "work", "rest", "country", "kim", "icu", "cyou", "buzz", "monster", "quest",
    "sbs", "cfd", "bond", "men", "stream", "download",
})

PHISH_WORDS = frozenset({
    "login", "signin", "verify", "verification", "secure", "update", "account", "wallet",
    "support", "helpdesk", "billing", "confirm", "unlock", "kyc",
})

# brand token -> genuine registered domains
BRAND_DOMAINS: dict[str, frozenset[str]] = {
    "sbi": frozenset({"sbi.co.in", "onlinesbi.sbi", "onlinesbi.com", "sbicard.com", "sbilife.co.in", "sbimf.com"}),
    "hdfc": frozenset({"hdfcbank.com", "hdfc.com", "hdfcergo.com", "hdfclife.com", "hdfcsec.com"}),
    "icici": frozenset({"icicibank.com", "icicidirect.com", "iciciprulife.com", "icicilombard.com"}),
    "axisbank": frozenset({"axisbank.com"}),
    "kotak": frozenset({"kotak.com"}),
    "pnb": frozenset({"pnbindia.in", "netpnb.com"}),
    "paytm": frozenset({"paytm.com", "paytmbank.com"}),
    "phonepe": frozenset({"phonepe.com"}),
    "npci": frozenset({"npci.org.in", "bhimupi.org.in"}),
    "bhim": frozenset({"bhimupi.org.in", "npci.org.in"}),
    "irctc": frozenset({"irctc.co.in"}),
    "rbi": frozenset({"rbi.org.in"}),
    "uidai": frozenset({"uidai.gov.in"}),
    "aadhaar": frozenset({"uidai.gov.in"}),
    "gpay": frozenset({"pay.google.com", "google.com"}),
    "googlepay": frozenset({"pay.google.com", "google.com"}),
    "amazon": frozenset({
        "amazon.in", "amazon.com", "amazon.co.uk", "amazon.ae", "amazon.de", "amazon.ca",
        "amazon.com.au", "amazon.sg", "amazonpay.in", "amazonaws.com",
    }),
    "flipkart": frozenset({"flipkart.com"}),
    "jio": frozenset({"jio.com", "ril.com"}),
    "airtel": frozenset({"airtel.in", "airtel.com"}),
}
BRAND_DOMAINS_EXTRA: dict[str, frozenset[str]] = {
    "google": frozenset({"google.com", "google.co.in", "gmail.com", "youtube.com", "gstatic.com", "googleapis.com"}),
    "microsoft": frozenset({"microsoft.com", "live.com", "office.com", "microsoftonline.com", "outlook.com"}),
    "apple": frozenset({"apple.com", "icloud.com"}),
}
_ALL_BRANDS: dict[str, frozenset[str]] = {**BRAND_DOMAINS, **BRAND_DOMAINS_EXTRA}
_ALL_OFFICIAL = frozenset().union(*_ALL_BRANDS.values())
_OFFICIAL_LABELS = frozenset(d.split(".")[0] for d in frozenset().union(*BRAND_DOMAINS.values()) if len(d.split(".")[0]) >= 5)

_MULTIPART_SUFFIXES = frozenset({
    "co.in", "org.in", "net.in", "gov.in", "nic.in", "ac.in", "res.in", "firm.in", "gen.in",
    "ind.in", "edu.in", "co.uk", "org.uk", "com.au", "co.za", "com.sg", "co.nz",
})


# --------------------------------------------------------------------------
# Exceptions & small types
# --------------------------------------------------------------------------
@dataclass(frozen=True)
class DomainNaming:
    registered: Optional[str]
    label: Optional[str]
    suffix: Optional[str]
    subdomain: str


@dataclass
class ExpansionResult:
    final_url: str
    chain: list[RedirectHop] = field(default_factory=list)
    error_code: Optional[str] = None
    error_message: Optional[str] = None



def _verify_peer_is_public(response: httpx.Response) -> None:
    """After connecting, confirm the socket really went to a public address."""
    try:
        stream = response.extensions.get("network_stream")
        addr = stream.get_extra_info("server_addr") if stream is not None else None
    except Exception:  # extension not available on this httpcore version
        return
    if addr and not _is_public_ip(str(addr[0])):
        raise UnsafeTargetError("The link connected to a private or internal network address.")


# --------------------------------------------------------------------------
# Domain naming helpers
# --------------------------------------------------------------------------
def inspect_naming(host: str) -> DomainNaming:
    host = host.strip().rstrip(".").lower()   # 'example.com.' and 'EXAMPLE.com' are the same site
    if _is_ip(host):
        return DomainNaming(None, None, None, "")
    if _EXTRACT is not None:
        try:
            ext = _EXTRACT(host)
            if ext.domain and ext.suffix:
                return DomainNaming(f"{ext.domain}.{ext.suffix}", ext.domain, ext.suffix, ext.subdomain)
        except Exception:  # pragma: no cover
            logger.debug("tldextract failed for %s", host, exc_info=True)
    labels = host.split(".")
    if len(labels) < 2:
        return DomainNaming(None, None, None, "")
    n = 3 if len(labels) >= 3 and ".".join(labels[-2:]) in _MULTIPART_SUFFIXES else 2
    reg_labels = labels[-n:]
    return DomainNaming(
        ".".join(reg_labels), reg_labels[0], ".".join(reg_labels[1:]), ".".join(labels[:-n])
    )


def is_shortener(host: str, naming: Optional[DomainNaming] = None) -> bool:
    host = host.rstrip(".").lower()
    naming = naming or inspect_naming(host)
    return host in SHORTENERS or (naming.registered in SHORTENERS if naming.registered else False)


# --------------------------------------------------------------------------
# Safe redirect expansion
# --------------------------------------------------------------------------
def expand_url(start: NormalizedUrl, max_hops: int = MAX_REDIRECTS) -> ExpansionResult:
    """Follow redirects manually and safely; never read response bodies."""
    current = start
    chain: list[RedirectHop] = []
    timeout = httpx.Timeout(HTTP_TIMEOUT, connect=HTTP_CONNECT_TIMEOUT)
    headers = {"User-Agent": USER_AGENT, "Accept": "text/html,*/*;q=0.5"}

    # verify=False: we only read headers here (a separate step judges the certificate), and
    # phishing sites often have broken certs but we still want to see where they redirect.
    # trust_env=False: ignore proxy env vars so the SSRF checks cannot be bypassed.
    with httpx.Client(follow_redirects=False, timeout=timeout, headers=headers,
                      verify=False, trust_env=False) as client:
        for hop in range(max_hops + 1):
            port = current.port or (443 if current.scheme == "https" else 80)
            try:
                assert_public_host(current.host, port)
            except UnsafeTargetError as exc:
                chain.append(RedirectHop(url=current.url, status_code=None, note="blocked: internal address"))
                return ExpansionResult(current.url, chain, "unsafe_target", str(exc))
            except DnsResolutionError as exc:
                chain.append(RedirectHop(url=current.url, status_code=None, note="domain does not resolve"))
                return ExpansionResult(current.url, chain, "dns", str(exc))

            try:
                with client.stream("GET", current.url) as response:
                    _verify_peer_is_public(response)
                    status = response.status_code
                    location = response.headers.get("location")
            except UnsafeTargetError as exc:
                chain.append(RedirectHop(url=current.url, status_code=None, note="blocked: internal address"))
                return ExpansionResult(current.url, chain, "unsafe_target", str(exc))
            except httpx.TimeoutException:
                chain.append(RedirectHop(url=current.url, status_code=None, note="timed out"))
                return ExpansionResult(current.url, chain, "timeout", "The site took too long to respond.")
            except httpx.HTTPError as exc:
                chain.append(RedirectHop(url=current.url, status_code=None, note="connection failed"))
                return ExpansionResult(current.url, chain, "connect",
                                       f"Could not connect to the site ({type(exc).__name__}).")

            chain.append(RedirectHop(url=current.url, status_code=status))

            if status in REDIRECT_CODES and location:
                if hop == max_hops:
                    return ExpansionResult(current.url, chain, "too_many_redirects",
                                           f"More than {max_hops} redirects; stopped following.")
                try:
                    current = normalize_url(urljoin(current.url, location))
                except InvalidURLError as exc:
                    return ExpansionResult(current.url, chain, "bad_redirect",
                                           f"The site redirects somewhere unusable: {exc}")
                continue
            return ExpansionResult(current.url, chain)

    return ExpansionResult(current.url, chain, "too_many_redirects", "Redirect limit reached.")


# --------------------------------------------------------------------------
# WHOIS / domain age
# --------------------------------------------------------------------------
def _coerce_datetime(value) -> Optional[datetime]:
    if isinstance(value, (list, tuple, set)):
        parsed = [d for d in (_coerce_datetime(v) for v in value) if d is not None]
        return min(parsed) if parsed else None
    if isinstance(value, datetime):
        dt = value
    elif isinstance(value, str) and _dateparser is not None:
        try:
            dt = _dateparser.parse(value)
        except (ValueError, OverflowError):
            return None
    else:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def lookup_domain_age(domain: str, timeout: float = WHOIS_TIMEOUT) -> tuple[Optional[datetime], Optional[str], Optional[str]]:
    """Return (created_on, registrar, error). Never raises."""
    if _whois is None:
        return None, None, "WHOIS support is not installed (pip install python-whois)."

    executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="safelink-whois")
    future = executor.submit(_whois.whois, domain)
    try:
        data = future.result(timeout=timeout)
    except FutureTimeout:
        return None, None, "WHOIS lookup timed out."
    except Exception as exc:  # python-whois raises many different error types
        logger.debug("whois failed for %s", domain, exc_info=True)
        return None, None, f"WHOIS lookup failed ({type(exc).__name__})."
    finally:
        executor.shutdown(wait=False, cancel_futures=True)

    if not data:
        return None, None, "No WHOIS record returned."
    created = _coerce_datetime(data.get("creation_date"))
    registrar = data.get("registrar")
    if isinstance(registrar, (list, tuple)):
        registrar = registrar[0] if registrar else None
    registrar = str(registrar)[:120] if registrar else None
    if created is None:
        return None, registrar, "WHOIS record has no creation date (privacy-protected or unsupported TLD)."
    return created, registrar, None


# --------------------------------------------------------------------------
# TLS inspection
# --------------------------------------------------------------------------
def _host_matches(host: str, names: list[str]) -> bool:
    host = host.lower()
    for name in names:
        n = name.lower()
        if n == host:
            return True
        if n.startswith("*.") and host.endswith(n[1:]) and host.count(".") == n.count("."):
            return True
    return False


def _handshake(ip: str, host: str, port: int, timeout: float, ctx: ssl.SSLContext):
    with socket.create_connection((ip, port), timeout=timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as tls_sock:
            return tls_sock.getpeercert(binary_form=True), tls_sock.version()


def _fill_from_der(info: SslInfo, der: bytes, host: str) -> None:
    try:
        cert = x509.load_der_x509_certificate(der)
    except ValueError:
        return

    not_before = getattr(cert, "not_valid_before_utc", None)
    not_after = getattr(cert, "not_valid_after_utc", None)
    if not_before is None:  # older cryptography releases
        not_before = cert.not_valid_before.replace(tzinfo=timezone.utc)
        not_after = cert.not_valid_after.replace(tzinfo=timezone.utc)
    info.not_before = not_before
    info.not_after = not_after
    info.days_remaining = (not_after - datetime.now(timezone.utc)).days

    def first(name: x509.Name, oid) -> Optional[str]:
        attrs = name.get_attributes_for_oid(oid)
        return str(attrs[0].value) if attrs else None

    info.subject_common_name = first(cert.subject, NameOID.COMMON_NAME)
    info.issuer = first(cert.issuer, NameOID.ORGANIZATION_NAME) or first(cert.issuer, NameOID.COMMON_NAME)
    info.self_signed = cert.issuer == cert.subject

    names: list[str] = []
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        names = list(san.get_values_for_type(x509.DNSName))
    except x509.ExtensionNotFound:
        pass
    if not names and info.subject_common_name:
        names = [info.subject_common_name]
    info.san_names = names[:10]
    info.hostname_matches = _host_matches(host, names)


def inspect_ssl(host: str, port: int = 443, timeout: float = TLS_TIMEOUT) -> SslInfo:
    """Inspect a site's certificate. Never raises."""
    info = SslInfo(checked=True)
    try:
        ips = assert_public_host(host, port)
    except UnsafeTargetError as exc:
        info.connected = False
        info.error = str(exc)
        return info
    except DnsResolutionError as exc:
        info.connected = False
        info.error = str(exc)
        return info

    ip = next((i for i in ips if ":" not in i), ips[0])  # prefer IPv4
    der: Optional[bytes] = None
    verify_error: Optional[str] = None

    try:
        der, info.tls_version = _handshake(ip, host, port, timeout, ssl.create_default_context())
        info.connected = True
        info.valid = True
    except ssl.SSLCertVerificationError as exc:  # must come before generic SSLError
        verify_error = exc.verify_message or str(exc)
        info.connected = True
        info.valid = False
        info.error = verify_error
    except (OSError, ssl.SSLError) as exc:
        info.connected = False
        info.error = f"Could not complete a secure (TLS) connection ({type(exc).__name__})."
        return info

    if verify_error is not None:
        relaxed = ssl.create_default_context()
        relaxed.check_hostname = False
        relaxed.verify_mode = ssl.CERT_NONE
        try:
            der, info.tls_version = _handshake(ip, host, port, timeout, relaxed)
        except (OSError, ssl.SSLError):
            der = None

    if der and _HAS_CRYPTO:
        _fill_from_der(info, der, host)
    return info


# --------------------------------------------------------------------------
# Flag builders
# --------------------------------------------------------------------------
def _flag(code: str, sev: Severity, message: str, points: int) -> RiskFlag:
    return RiskFlag(code=code, severity=sev, message=message, points=points)


def _whois_flags(info: DomainInfo) -> list[RiskFlag]:
    if info.is_known_shortener:
        return []
    if info.age_days is None:
        reg = info.registered_domain or ""
        if reg.endswith((".gov.in", ".nic.in")) or not info.whois_error:
            return []
        return [_flag("DOMAIN_AGE_UNKNOWN", Severity.LOW,
                      "Could not confirm when this domain was registered. " + info.whois_error, 8)]
    age = info.age_days
    if age < 30:
        return [_flag("DOMAIN_VERY_NEW", Severity.HIGH,
                      f"This domain was registered only {age} day(s) ago. Scam sites are usually brand new.", 35)]
    if age < 90:
        return [_flag("DOMAIN_NEW", Severity.MEDIUM,
                      f"This domain is only {age} days old. Genuine banks and apps use long-established domains.", 25)]
    if age < 180:
        return [_flag("DOMAIN_RECENT", Severity.LOW,
                      f"This domain is under 6 months old ({age} days).", 12)]
    if age < 365:
        return [_flag("DOMAIN_YOUNG", Severity.LOW,
                      f"This domain is less than a year old ({age} days).", 5)]
    return []


def _ssl_flags(info: SslInfo) -> list[RiskFlag]:
    flags: list[RiskFlag] = []
    if info.valid is False:
        msg = (info.error or "").lower()
        if "expired" in msg:
            flags.append(_flag("SSL_EXPIRED", Severity.HIGH,
                               "The site's security certificate has expired. Legitimate sites keep this current.", 30))
        elif "mismatch" in msg or info.hostname_matches is False:
            flags.append(_flag("SSL_HOSTNAME_MISMATCH", Severity.HIGH,
                               "The security certificate was issued for a different website than the one you are visiting.", 30))
        elif "self-signed" in msg or "self signed" in msg or info.self_signed:
            flags.append(_flag("SSL_SELF_SIGNED", Severity.HIGH,
                               "The site uses a self-made security certificate that no browser trusts.", 30))
        else:
            flags.append(_flag("SSL_UNTRUSTED", Severity.HIGH,
                               "The site's security certificate is not trusted"
                               + (f" ({info.error})." if info.error else "."), 28))
    elif info.valid is None and info.connected is False and info.error:
        flags.append(_flag("SSL_UNREACHABLE", Severity.LOW,
                           "Could not set up a secure connection to the site. " + info.error, 8))
    if info.valid and info.days_remaining is not None and 0 <= info.days_remaining <= 7:
        flags.append(_flag("SSL_EXPIRING_SOON", Severity.LOW,
                           f"The security certificate expires in {info.days_remaining} day(s).", 4))
    return flags


# --------------------------------------------------------------------------
# Evasion detection (Phase 3 hardening): canonical decoding, IDN look-alikes,
# subdomain brand spoofing, sensitive action tokens
# --------------------------------------------------------------------------
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f]")
_PCT_UNRESERVED_RE = re.compile(r"%(?:3[0-9]|4[1-9a-fA-F]|5[0-9aA]|6[1-9a-fA-F]|7[0-9aA])")  # %30-%39 %41-%5A %61-%7A


@dataclass(frozen=True)
class CanonicalView:
    """The URL as a browser would really read it (decoded, trailing dots gone)."""
    host: str            # ASCII/punycode host
    host_unicode: str    # decoded Unicode host (what a human sees)
    path: str
    query: str
    decode_passes: int   # max percent-decoding passes that changed the path/query
    unreserved_encoded: int   # count of %XX that hide ordinary letters/digits

    @property
    def text(self) -> str:
        return f"{self.host_unicode}{self.path}" + (f"?{self.query}" if self.query else "")


def decode_label(label: str) -> tuple[str, bool]:
    """Decode a punycode label to Unicode. Returns (text, ok). ASCII labels are returned unchanged."""
    if not label.lower().startswith("xn--"):
        return label, True
    try:
        if _idna is not None:
            return _idna.decode(label), True
        return label.encode("ascii").decode("idna"), True
    except Exception:
        return label, False


def host_to_unicode(host: str) -> str:
    return ".".join(decode_label(l)[0] for l in host.split("."))


def canonical_view(nu: NormalizedUrl) -> CanonicalView:
    parts = urlsplit(nu.url)
    path, p1 = bounded_unquote(parts.path)
    query, p2 = bounded_unquote(parts.query)
    return CanonicalView(
        host=nu.host, host_unicode=host_to_unicode(nu.host),
        path=_CTRL_RE.sub("", path), query=_CTRL_RE.sub("", query),
        decode_passes=max(p1, p2),
        unreserved_encoded=len(_PCT_UNRESERVED_RE.findall(parts.path + "?" + parts.query)),
    )


# Characters that LOOK like Latin letters but belong to other scripts.
_CONFUSABLES = {
    # Cyrillic
    "а": "a", "е": "e", "ё": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x", "і": "i", "ї": "i",
    "ј": "j", "ѕ": "s", "һ": "h", "ӏ": "l", "к": "k", "м": "m", "н": "h", "т": "t", "ԁ": "d", "ԛ": "q",
    "ԝ": "w", "ѡ": "w", "ѵ": "v", "ь": "b",
    # Greek
    "α": "a", "ε": "e", "ι": "i", "κ": "k", "ν": "v", "ο": "o", "ρ": "p", "τ": "t", "υ": "u", "χ": "x",
    "γ": "y", "η": "n", "μ": "u", "ω": "w",
    # Armenian / Latin look-alikes
    "օ": "o", "ս": "u", "ɡ": "g", "ı": "i", "ɑ": "a",
}
_CJK_FAMILY = {"HAN", "HIRAGANA", "KATAKANA", "HANGUL", "BOPOMOFO"}


def skeleton(text: str) -> str:
    """Fold look-alike characters to plain Latin so 'аррӏе' (Cyrillic) compares equal to 'apple'."""
    folded = unicodedata.normalize("NFKC", text).lower()
    return "".join(_CONFUSABLES.get(ch, ch) for ch in folded)


def _script_of(ch: str) -> Optional[str]:
    if not ch.isalpha():
        return None
    first = unicodedata.name(ch, "").split(" ")[0]
    return "HAN" if first == "CJK" else (first or None)


_BRAND_NAMES: frozenset[str] = frozenset()  # filled after BRAND tables exist (see _init_brand_names)


def _idn_flag(host: str) -> Optional[RiskFlag]:
    """HOMOGLYPH_OR_IDN_RISK: judge every xn-- / non-ASCII label by what it really looks like."""
    best: Optional[RiskFlag] = None

    def consider(flag: RiskFlag) -> None:
        nonlocal best
        if best is None or flag.points > best.points:
            best = flag

    for raw in host.split("."):
        if not (raw.startswith("xn--") or not raw.isascii()):
            continue
        label, ok = decode_label(raw)
        shown = f"'{label}' (written {raw} in the address)" if raw != label else f"'{label}'"
        if not ok:
            consider(_flag("HOMOGLYPH_OR_IDN_RISK", Severity.MEDIUM,
                           f"The domain part {raw!r} claims to be an international name but cannot be decoded - "
                           "a sign of a deliberately disguised address.", 14))
            continue
        scripts = {s for s in (_script_of(c) for c in label) if s}
        mixed = len(scripts) > 1 and not scripts <= _CJK_FAMILY
        skel = skeleton(label)
        non_latin = bool(scripts - {"LATIN"})
        all_confusable = non_latin and all(c in _CONFUSABLES or c.isascii() or not c.isalpha() for c in label)
        brand = next((b for b in _BRAND_NAMES if non_latin or mixed or label != skel
                      if b == skel or (len(b) >= 5 and any(t == b for t in re.split(r"[-_]", skel)))
                      or (len(b) >= 5 and 0 < Levenshtein.distance(skel, b) <= 1 and (non_latin or mixed))), None)
        if brand and (non_latin or mixed):
            consider(_flag("HOMOGLYPH_OR_IDN_RISK", Severity.CRITICAL,
                           f"The domain part {shown} is made of look-alike characters that read as '{brand}'. "
                           f"This is a classic trick to impersonate {brand.upper()}.", 48))
        elif mixed:
            names = ", ".join(sorted(s.title() for s in scripts))
            consider(_flag("HOMOGLYPH_OR_IDN_RISK", Severity.HIGH,
                           f"The domain part {shown} mixes alphabets ({names}). Genuine sites almost never do this; "
                           "scammers do it to imitate a trusted name.", 40))
        elif all_confusable:
            consider(_flag("HOMOGLYPH_OR_IDN_RISK", Severity.HIGH,
                           f"The domain part {shown} uses non-English letters that look exactly like English ones "
                           f"(it reads as '{skel}').", 32))
        elif non_latin:
            consider(_flag("HOMOGLYPH_OR_IDN_RISK", Severity.LOW,
                           f"The domain uses an international (non-English) name {shown}. This can be genuine, "
                           "but check the spelling carefully.", 8))
        else:
            consider(_flag("HOMOGLYPH_OR_IDN_RISK", Severity.LOW,
                           f"The domain uses accented or special letters {shown}, which can disguise a look-alike.", 8))
    return best


# ---- subdomain brand spoofing -------------------------------------------------
AUTH_TERMS = frozenset({"signin", "sign-in", "login", "logon", "secure", "security", "account", "accounts", "verify",
                        "verification", "auth", "authenticate", "wallet", "banking", "netbanking", "securitycheck",
                        "security-check", "session", "update", "support", "helpdesk", "confirm"})
STRONG_AUTH_TERMS = frozenset({"signin", "sign-in", "login", "logon", "secure", "security", "verify", "auth",
                               "authenticate", "securitycheck", "security-check", "verification"})


def _subdomain_spoof_flag(naming: DomainNaming) -> Optional[RiskFlag]:
    reg = naming.registered
    if not reg or not naming.subdomain or reg in _ALL_OFFICIAL or reg.endswith((".gov.in", ".nic.in")):
        return None
    labels = [skeleton(decode_label(l)[0]) for l in naming.subdomain.split(".") if l]
    joined = ".".join(labels)
    tokens = [t for l in labels for t in re.split(r"[_]", l) if t]
    dash_tokens = [t for l in labels for t in re.split(r"[-_]", l) if t]
    shown = naming.subdomain[:70]

    embedded = next((d for d in sorted(_ALL_OFFICIAL, key=len, reverse=True)
                     if re.search(rf"(^|\.){re.escape(d)}(\.|$)", joined)), None)
    brand = next((b for b, official in _ALL_BRANDS.items() if reg not in official
                  and any(t == b or (len(b) >= 4 and b in t) for t in dash_tokens)), None)
    auth = sorted({t for t in tokens + dash_tokens if t in AUTH_TERMS} |
                  {t for t in ("security-check", "securitycheck") if t in joined})

    if embedded:
        return _flag("SUBDOMAIN_BRAND_SPOOF", Severity.CRITICAL,
                     f"The address starts with '{embedded}' but the website really belongs to '{reg}'. "
                     f"Everything before '{reg}' is just a label the site owner chose ('{shown}').", 45)
    if brand:
        extra = f" and login-style words ({', '.join(auth[:3])})" if auth else ""
        return _flag("SUBDOMAIN_BRAND_SPOOF", Severity.HIGH,
                     f"The name '{brand.upper()}'{extra} appears at the front of the address ('{shown}'), but the site "
                     f"really belongs to '{reg}', not {brand.upper()}.", 40 if auth else 32)
    if len({t for t in auth if t in STRONG_AUTH_TERMS}) >= 2:
        return _flag("SUBDOMAIN_BRAND_SPOOF", Severity.MEDIUM,
                     f"The front of the address piles up login/security words ('{shown}') in front of an unrelated "
                     f"site '{reg}' - a common way to look official.", 18)
    return None


# ---- sensitive action tokens ------------------------------------------------------
_STRONG_COMPOUNDS = {"upipin": "upi-pin", "seedphrase": "seed-phrase", "recoveryphrase": "recovery-phrase"}
_MEDIUM_COMPOUNDS = {"resetpassword": "reset-password", "verifyaccount": "verify-account",
                     "kycupdate": "kyc-update", "updatekyc": "kyc-update", "verifykyc": "kyc-update"}
_STRONG_BIGRAMS = {("upi", "pin"): "upi-pin", ("seed", "phrase"): "seed-phrase", ("recovery", "phrase"): "recovery-phrase",
                   ("secret", "phrase"): "seed-phrase"}
_MEDIUM_BIGRAMS = {("reset", "password"): "reset-password", ("verify", "account"): "verify-account",
                   ("account", "verify"): "verify-account", ("kyc", "update"): "kyc-update",
                   ("update", "kyc"): "kyc-update", ("verify", "kyc"): "kyc-update"}
_STRONG_WORDS = {"mpin": "mpin", "cvv": "cvv"}
_CONTEXT_WORDS = {"otp": "otp", "pin": "pin"}      # only suspicious next to an action word or at the tail
_ACTION_VERBS = frozenset({"enter", "update", "change", "reset", "verify", "confirm", "share", "submit", "send", "set",
                           "reveal", "validate", "activate", "authenticate", "generate", "forgot", "your"})
_TRUST_WORDS = frozenset({"help", "support", "privacy", "policy", "terms", "official", "verified", "secure", "trusted",
                          "portal", "customer", "care", "service", "services", "center", "centre", "assistance",
                          "helpdesk", "safety", "security", "about", "legal", "faq", "contact"})
_DOC_WORDS = frozenset({"docs", "doc", "documentation", "api", "developer", "developers", "reference", "blog", "wiki",
                        "article", "articles", "guide", "guides", "tutorial", "tutorials", "learn", "glossary",
                        "changelog", "sdk", "swagger", "openapi", "readme"})
_SENSITIVE_QUERY_KEYS = {"mpin": 35, "upi_pin": 35, "upipin": 35, "cvv": 35, "seed": 35, "mnemonic": 35,
                         "seedphrase": 35, "otp": 14, "pin": 14, "password": 14, "passwd": 14}


def _sensitive_hits(path: str, query: str) -> tuple[dict[str, int], bool, bool]:
    """Return ({token: points}, camouflaged, docs_context)."""
    hits: dict[str, int] = {}

    def scan_words(words: list[str]) -> None:
        for i, w in enumerate(words):
            nxt = words[i + 1] if i + 1 < len(words) else None
            if nxt and (w, nxt) in _STRONG_BIGRAMS:
                hits[_STRONG_BIGRAMS[(w, nxt)]] = 35
            if nxt and (w, nxt) in _MEDIUM_BIGRAMS:
                tok = _MEDIUM_BIGRAMS[(w, nxt)]
                hits.setdefault(tok, 8 if tok == "reset-password" else 14)
            if w in _STRONG_WORDS:
                hits[_STRONG_WORDS[w]] = 35
            if w in _CONTEXT_WORDS:
                prev = words[i - 1] if i else None
                if prev in _ACTION_VERBS or nxt in _ACTION_VERBS:
                    hits.setdefault(_CONTEXT_WORDS[w], 14)          # "enter-otp", "update-pin"
                elif i == len(words) - 1:
                    hits.setdefault(_CONTEXT_WORDS[w], 8)           # bare tail like /login/otp: weak on its own

    segments = [s for s in path.lower().split("/") if s]
    words = [w for w in re.split(r"[^a-z0-9]+", path.lower()) if w]
    scan_words(words)
    for seg in segments:  # compounds without separators, e.g. /updateupipin
        squeezed = re.sub(r"[^a-z0-9]", "", seg)
        for key, tok in _STRONG_COMPOUNDS.items():
            if key in squeezed:
                hits[tok] = 35
        for key, tok in _MEDIUM_COMPOUNDS.items():
            if key in squeezed:
                hits.setdefault(tok, 8 if tok == "reset-password" else 14)

    for pair in query.lower().split("&"):
        key, _, value = pair.partition("=")
        key = re.sub(r"[^a-z0-9_]", "", key)
        if key in _SENSITIVE_QUERY_KEYS and value:
            hits[key.replace("_", "-")] = max(hits.get(key.replace("_", "-"), 0), _SENSITIVE_QUERY_KEYS[key])
        scan_words([w for w in re.split(r"[^a-z0-9]+", key + " " + value) if w])

    if "upi-pin" in hits or "mpin" in hits:
        hits.pop("pin", None)          # do not count the same thing twice
    docs = bool(_DOC_WORDS & set(words))
    trust = len(_TRUST_WORDS & set(words[:-3] if len(words) > 3 else words))
    return hits, trust >= 2, docs


def _sensitive_flag(view: CanonicalView, naming: DomainNaming) -> Optional[RiskFlag]:
    if naming.registered in _ALL_OFFICIAL or (naming.registered or "").endswith((".gov.in", ".nic.in")):
        return None
    hits, camouflaged, docs = _sensitive_hits(view.path, view.query)
    if not hits:
        return None
    if docs:  # documentation pages: ordinary tokens are noise, strong ones count half
        hits = {t: p // 2 for t, p in hits.items() if p >= 35}
        camouflaged = False
        if not hits:
            return None
    points = sum(sorted(hits.values(), reverse=True)[:2])
    meaningful = any(p >= 14 for p in hits.values())
    if camouflaged and meaningful:
        points += 10
    points = min(points, 45)
    names = ", ".join(f"'{t}'" for t in sorted(hits, key=lambda t: -hits[t])[:3])
    strong = any(p >= 30 for p in hits.values())
    what = ("asks for your UPI PIN, card or recovery details" if strong else
            "mentions a sensitive step (such as a one-time password, PIN or account verification)")
    camo = (" It is buried behind reassuring words like 'help', 'support' or 'official' to look trustworthy."
            if camouflaged and meaningful else "")
    tail = (" Real banks and apps never ask for your UPI PIN, OTP or recovery phrase on a web page." if strong else "")
    return _flag("SENSITIVE_ACTION_TOKEN", Severity.HIGH if points >= 25 else Severity.MEDIUM,
                 f"The link's path {what} ({names}).{camo}{tail}", max(points, 6))


def _encoding_flag(nu: NormalizedUrl, view: CanonicalView) -> Optional[RiskFlag]:
    if nu.obfuscated_host:
        return _flag("URL_ENCODING_OBFUSCATION", Severity.MEDIUM,
                     "The website name in this link is written in percent-codes (like %70%61...) so you cannot read "
                     "it. We decoded it to check the real address.", 20)
    if view.decode_passes >= 2:
        return _flag("URL_ENCODING_OBFUSCATION", Severity.MEDIUM,
                     "Parts of the link are encoded more than once, a trick to hide their real meaning. "
                     "We decoded them to check.", 15)
    if view.unreserved_encoded >= 3:
        return _flag("URL_ENCODING_OBFUSCATION", Severity.LOW,
                     "Ordinary letters in the link are written as percent-codes, which hides words from the eye. "
                     "We decoded them to check.", 12)
    return None


_BRAND_NAMES = frozenset(_ALL_BRANDS) | _OFFICIAL_LABELS  # look-alike targets for the IDN check


def _brand_flags(host: str, naming: DomainNaming, skip_token_brand: bool = False) -> list[RiskFlag]:
    reg = naming.registered
    if reg is None or reg in _ALL_OFFICIAL or reg.endswith((".gov.in", ".nic.in")):
        return []

    flags: list[RiskFlag] = []
    tokens = [t for t in re.split(r"[.\-_]", host) if t]
    for brand, official in ([] if skip_token_brand else _ALL_BRANDS.items()):
        if reg in official:
            continue
        if any(t == brand or (len(brand) >= 4 and brand in t) for t in tokens):
            flags.append(_flag(
                "BRAND_IMPERSONATION", Severity.HIGH,
                f"The address uses the name '{brand.upper()}' but is not a genuine {brand.upper()} website "
                f"(it belongs to {reg}).", 28))
            break

    label = naming.label or ""
    if label and label not in _OFFICIAL_LABELS:
        for official in sorted(_OFFICIAL_LABELS):
            limit = 1 if len(official) < 8 else 2
            dist = Levenshtein.distance(label, official)
            if 0 < dist <= limit:
                flags.append(_flag(
                    "TYPOSQUAT", Severity.HIGH,
                    f"'{reg}' is spelled almost like '{official}' - a common trick to fake a trusted brand.", 32))
                break
    return flags


def _static_flags(final: NormalizedUrl, naming: DomainNaming) -> list[RiskFlag]:
    flags: list[RiskFlag] = []
    host = final.host

    if _is_ip(host):
        flags.append(_flag("IP_ADDRESS_HOST", Severity.HIGH,
                           "The link uses a raw IP address instead of a website name. Genuine services do not do this.", 25))
    if final.has_userinfo:
        flags.append(_flag("URL_USERINFO", Severity.HIGH,
                           f"The link contains an '@' trick: everything before it is ignored and the real destination is {host}.", 25))
    idn = _idn_flag(host)
    if idn:
        flags.append(idn)

    tld = (naming.suffix or "").rsplit(".", 1)[-1]
    if tld in SUSPICIOUS_TLDS:
        flags.append(_flag("SUSPICIOUS_TLD", Severity.MEDIUM,
                           f"Domains ending in '.{tld}' are cheap and heavily used by scammers.", 12))

    if naming.subdomain and naming.subdomain.count(".") >= 2:
        flags.append(_flag("MANY_SUBDOMAINS", Severity.LOW,
                           "The address has many sub-domain parts, a trick to bury the real site name.", 8))
    if final.port not in (None, 80, 443):
        flags.append(_flag("ODD_PORT", Severity.MEDIUM,
                           f"The link uses an unusual port ({final.port}).", 8))
    if len(final.url) > 200:
        flags.append(_flag("LONG_URL", Severity.LOW, "The link is unusually long.", 4))
    if naming.label and not naming.label.startswith("xn--") and naming.label.count("-") >= 3:  # punycode hyphens are normal
        flags.append(_flag("MANY_HYPHENS", Severity.LOW,
                           "The domain name is stuffed with hyphens, typical of throw-away scam sites.", 6))

    tokens = {t for t in re.split(r"[.\-_]", host) if t}
    hits = sorted(tokens & PHISH_WORDS)
    if hits:
        flags.append(_flag("PHISHING_WORDS_IN_HOST", Severity.MEDIUM,
                           "The domain contains words like " + ", ".join(repr(h) for h in hits)
                           + ", often used to look official.", 8))

    spoof = _subdomain_spoof_flag(naming)
    if spoof:
        flags.append(spoof)
    flags.extend(_brand_flags(host, naming, skip_token_brand=spoof is not None))  # one brand flag, not two

    view = canonical_view(final)
    for extra in (_encoding_flag(final, view), _sensitive_flag(view, naming)):
        if extra:
            flags.append(extra)
    return flags


# --------------------------------------------------------------------------
# Public entry point
# --------------------------------------------------------------------------
def scan_url(
    raw_url: str,
    *,
    expand: bool = True,
    check_whois: bool = True,
    check_ssl: bool = True,
) -> UrlScanResponse:
    """Run all Phase 1 URL forensics. Raises InvalidURLError for unusable input."""
    start = normalize_url(raw_url)
    flags: list[RiskFlag] = []
    chain: list[RedirectHop] = []
    final = start

    start_naming = inspect_naming(start.host)
    started_as_shortener = is_shortener(start.host, start_naming)
    if started_as_shortener:
        flags.append(_flag("SHORTENED_URL", Severity.LOW,
                           "This is a shortened link, which hides the real destination.", 6))

    if expand:
        result = expand_url(start)
        chain = result.chain
        try:
            final = normalize_url(result.final_url)
        except InvalidURLError:
            final = start

        redirects = sum(1 for h in chain if h.status_code in REDIRECT_CODES)
        if redirects >= 3:
            flags.append(_flag("LONG_REDIRECT_CHAIN", Severity.MEDIUM,
                               f"The link bounces through {redirects} redirects before landing.", 8))
        final_naming = inspect_naming(final.host)
        if final.url != start.url and final_naming.registered != start_naming.registered:
            if started_as_shortener:
                flags.append(_flag("SHORTLINK_EXPANDED", Severity.INFO,
                                   f"The short link leads to {final.host}.", 0))
            else:
                flags.append(_flag("CROSS_DOMAIN_REDIRECT", Severity.LOW,
                                   f"The link silently redirects to a different site ({final.host}).", 5))

        code = result.error_code
        if code == "unsafe_target":
            flags.append(_flag("INTERNAL_ADDRESS", Severity.HIGH,
                               "The link points to a private/internal network address. We did not contact it.", 45))
        elif code == "dns":
            flags.append(_flag("DOMAIN_NOT_RESOLVING", Severity.LOW,
                               result.error_message or "The domain does not resolve (it may already be taken down).", 5))
        elif code == "too_many_redirects":
            flags.append(_flag("REDIRECT_LOOP", Severity.MEDIUM,
                               result.error_message or "Too many redirects.", 12))
        elif code == "bad_redirect":
            flags.append(_flag("BAD_REDIRECT", Severity.MEDIUM,
                               result.error_message or "The site redirects to an unusable address.", 15))
        elif code in ("timeout", "connect"):
            flags.append(_flag("SITE_UNREACHABLE", Severity.INFO,
                               (result.error_message or "The site could not be reached.")
                               + " Results below are based on the address only.", 0))

    naming = inspect_naming(final.host)
    final_is_shortener = is_shortener(final.host, naming)
    ip_host = _is_ip(final.host)

    if final_is_shortener:
        flags.append(_flag("SHORTLINK_UNRESOLVED", Severity.MEDIUM,
                           "We could not see where this short link leads, so we cannot vouch for it.", 10))
    if final.scheme == "http":
        flags.append(_flag("NO_HTTPS", Severity.MEDIUM,
                           "The site does not use HTTPS, so anything you type can be read or altered in transit.", 15))

    flags.extend(_static_flags(final, naming))

    # judge the link by what it REALLY says (percent-codes and punycode decoded), not by how it is spelled
    text_fields = {"link": canonical_view(final).text}
    if final.url != start.url:
        text_fields["original link"] = canonical_view(start).text
    flags.extend(bait_flags(text_fields))

    domain = DomainInfo(
        host=final.host,
        registered_domain=naming.registered,
        is_ip_address=ip_host,
        is_known_shortener=final_is_shortener,
    )
    ssl_info: Optional[SslInfo] = None

    want_whois = check_whois and naming.registered is not None and not ip_host and not final_is_shortener
    want_ssl = check_ssl and final.scheme == "https"

    if want_whois or want_ssl:
        with ThreadPoolExecutor(max_workers=2, thread_name_prefix="safelink-scan") as pool:
            whois_future = pool.submit(lookup_domain_age, naming.registered) if want_whois else None
            ssl_future = pool.submit(inspect_ssl, final.host, final.port or 443) if want_ssl else None

            if whois_future is not None:
                try:
                    created, registrar, err = whois_future.result()
                except Exception:  # lookup_domain_age should never raise, but be safe
                    logger.exception("whois worker crashed")
                    created, registrar, err = None, None, "WHOIS lookup failed."
                domain.created_on = created
                domain.registrar = registrar
                domain.whois_error = err
                if created is not None:
                    age = (datetime.now(timezone.utc) - created).days
                    if age >= 0:
                        domain.age_days = age

            if ssl_future is not None:
                try:
                    ssl_info = ssl_future.result()
                except Exception:
                    logger.exception("ssl worker crashed")
                    ssl_info = SslInfo(checked=True, error="TLS inspection failed unexpectedly.")

    flags.extend(_whois_flags(domain))
    if ssl_info is not None:
        flags.extend(_ssl_flags(ssl_info))

    return UrlScanResponse(
        input_url=raw_url.strip()[:MAX_URL_LENGTH],
        normalized_url=start.url,
        final_url=final.url,
        was_expanded=final.url != start.url,
        redirect_chain=chain,
        domain=domain,
        ssl=ssl_info,
        risk=build_risk(flags),
        scanned_at=datetime.now(timezone.utc),
    )
