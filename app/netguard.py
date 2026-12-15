"""netguard.py - the shared "never touch internal networks" toolkit (stdlib only).

Used by the URL scanner (forensics.py), the browser sandbox (sandbox.py) and the sandbox
worker, so there is exactly one definition of "is this address safe to contact?".
"""
from __future__ import annotations

import ipaddress
import re
import socket
from dataclasses import dataclass
from typing import Optional
from urllib.parse import unquote, urlsplit, urlunsplit

MAX_URL_LENGTH = 2048


class InvalidURLError(ValueError):
    """The supplied URL cannot be scanned."""


class UnsafeTargetError(Exception):
    """The host resolves to a private/internal address; we refuse to contact it."""


class DnsResolutionError(Exception):
    """The host name does not resolve."""


@dataclass(frozen=True)
class NormalizedUrl:
    url: str
    scheme: str
    host: str
    port: Optional[int]
    has_userinfo: bool
    unicode_host: bool
    obfuscated_host: bool = False   # the host was percent-encoded in the link (e.g. %70%61%79%74%6d)


# --------------------------------------------------------------------------
# Safe decoding helpers
# --------------------------------------------------------------------------
MAX_DECODE_PASSES = 3
_DOT_VARIANTS = str.maketrans({"\u3002": ".", "\uff0e": ".", "\uff61": "."})  # ideographic / fullwidth full stops
_BAD_HOST_CHARS = set("/\\?#@%")


def bounded_unquote(text: str, max_passes: int = MAX_DECODE_PASSES) -> tuple[str, int]:
    """Percent-decode ``text`` repeatedly, but at most ``max_passes`` times.

    Returns (decoded_text, number_of_passes_that_changed_something). Bounded so a hostile string
    cannot make us loop, and so double/triple encoding (%2570) is still seen in its real form.
    """
    changed = 0
    for _ in range(max_passes):
        decoded = unquote(text, errors="replace")
        if decoded == text:
            break
        text = decoded
        changed += 1
    return text, changed


# --------------------------------------------------------------------------
# URL normalisation
# --------------------------------------------------------------------------
_SCHEME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.\-]*://")
_BLOCKED_PREFIXES = ("javascript:", "data:", "file:", "vbscript:", "mailto:", "tel:", "sms:", "ftp:", "blob:")
_LABEL_RE = re.compile(r"^[a-z0-9_](?:[a-z0-9_\-]{0,61}[a-z0-9_])?$")  # no leading/trailing hyphen


def is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def normalize_url(raw: str) -> NormalizedUrl:
    """Validate and canonicalise a URL. Raises InvalidURLError."""
    if not isinstance(raw, str):
        raise InvalidURLError("URL must be text.")
    candidate = raw.strip()
    if not candidate:
        raise InvalidURLError("URL is empty.")
    if len(candidate) > MAX_URL_LENGTH:
        raise InvalidURLError(f"URL is longer than {MAX_URL_LENGTH} characters.")
    if any(ord(c) < 32 or ord(c) == 127 or c.isspace() for c in candidate):
        raise InvalidURLError("URL contains spaces or control characters.")

    if not _SCHEME_RE.match(candidate):
        if candidate.lower().startswith(_BLOCKED_PREFIXES):
            raise InvalidURLError("Only http and https links can be scanned.")
        candidate = "https://" + candidate.lstrip("/")

    try:
        parts = urlsplit(candidate)
        port = parts.port
    except ValueError as exc:
        raise InvalidURLError("URL is malformed (bad host or port).") from exc

    scheme = parts.scheme.lower()
    if scheme not in ("http", "https"):
        raise InvalidURLError("Only http and https links can be scanned.")

    # Browsers percent-decode the host, so we must judge the REAL host (and block internal targets hidden as %31%32%37...)
    host_raw, host_passes = bounded_unquote(parts.hostname or "")
    host_raw = host_raw.translate(_DOT_VARIANTS).rstrip(".")
    if not host_raw:
        raise InvalidURLError("URL has no host name.")
    if any(ord(c) < 33 or ord(c) == 127 for c in host_raw) or (_BAD_HOST_CHARS & set(host_raw)):
        raise InvalidURLError("Host name contains hidden or invalid characters.")
    if ":" in host_raw and not is_ip(host_raw):
        raise InvalidURLError("Host name contains hidden or invalid characters.")

    unicode_host = not host_raw.isascii()
    if unicode_host:
        try:
            host = host_raw.encode("idna").decode("ascii")
        except UnicodeError as exc:
            raise InvalidURLError("Host name is not a valid internationalised domain.") from exc
    else:
        host = host_raw.lower()

    if len(host) > 253:
        raise InvalidURLError("Host name is too long.")

    if not is_ip(host):
        labels = host.split(".")
        if len(labels) < 2:
            raise InvalidURLError("Host must be a full domain name (for example example.com).")
        if any(not _LABEL_RE.match(label) for label in labels):
            raise InvalidURLError("Host name contains invalid characters.")

    netloc_host = f"[{host}]" if ":" in host else host
    netloc = netloc_host + (f":{port}" if port else "")
    url = urlunsplit((scheme, netloc, parts.path or "/", parts.query, ""))  # fragment dropped

    return NormalizedUrl(
        url=url,
        scheme=scheme,
        host=host,
        port=port,
        has_userinfo="@" in parts.netloc,
        unicode_host=unicode_host,
        obfuscated_host=host_passes > 0,
    )


# --------------------------------------------------------------------------
# SSRF guard
# --------------------------------------------------------------------------
_NAT64 = ipaddress.ip_network("64:ff9b::/96")
_SIX_TO_FOUR = ipaddress.ip_network("2002::/16")


def is_public_ip(value: str) -> bool:
    """True only for globally routable unicast addresses.

    Rejects loopback, RFC1918 (10/8, 172.16/12, 192.168/16), link-local (169.254/16 incl. cloud
    metadata), CGNAT (100.64/10), multicast, unspecified, IPv6 ULA/link-local, and IPv4 addresses
    hidden inside IPv6 (IPv4-mapped, NAT64, 6to4).
    """
    try:
        ip = ipaddress.ip_address(value.split("%", 1)[0])
    except ValueError:
        return False
    if ip.version == 6:
        if ip.ipv4_mapped is not None:
            return is_public_ip(str(ip.ipv4_mapped))
        if ip in _NAT64:
            return is_public_ip(str(ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)))
        if ip in _SIX_TO_FOUR:
            return is_public_ip(str(ipaddress.IPv4Address((int(ip) >> 80) & 0xFFFFFFFF)))
    return ip.is_global and not ip.is_multicast


def assert_public_host(host: str, port: int) -> list[str]:
    """Resolve ``host`` and make sure EVERY address is public. Returns the addresses."""
    if is_ip(host):
        if not is_public_ip(host):
            raise UnsafeTargetError("The link points to a private or internal network address.")
        return [host]
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise DnsResolutionError(f"The domain '{host}' does not resolve.") from exc
    except UnicodeError as exc:
        raise DnsResolutionError(f"The domain '{host}' is not a valid host name.") from exc
    ips = sorted({str(info[4][0]) for info in infos})
    if not ips:
        raise DnsResolutionError(f"The domain '{host}' does not resolve.")
    if any(not is_public_ip(ip) for ip in ips):
        raise UnsafeTargetError("The link points to a private or internal network address.")
    return ips
