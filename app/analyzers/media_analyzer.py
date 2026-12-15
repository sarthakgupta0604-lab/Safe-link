"""media_analyzer.py - zero-retention Photo & File Malware / Stego Inspector.

Looks at a harmless-looking photo or attachment WITHOUT executing, rendering, extracting or storing anything.
Everything happens on an in-memory ``bytes`` object that is dropped when the function returns.

What it checks
--------------
1. Real type vs. claimed type   magic bytes (MZ, PK, 7z, Rar!, %PDF, ELF, <script/<html ...) against the file name and
                                MIME type: a ``.jpg`` that is really a Windows program or an APK is flagged.
2. Appended payloads (polyglots) the image format is parsed to find its REAL end (JPEG EOI, PNG IEND + CRC,
                                GIF trailer, WebP RIFF size, BMP size, PDF %%EOF); bytes after it are searched for
                                executables, archives and scripts, and measured for size and entropy.
3. Payloads inside metadata     comment / APPn / text chunks are searched for hidden programs and archives.
4. Metadata script / link scan  EXIF, XMP, PNG text and comments are searched for URLs, ``javascript:``, PowerShell,
                                ``cmd.exe``, ``eval(`` and base64 command payloads. Nothing is ever run.
5. Container peeking            ZIP / APK / Office files: the file LIST is read (never extracted) to spot executables,
                                macros, password protection and zip-bomb ratios. PDFs: active content and links.
6. QR codes                     decoded with the same logic as /api/scan/qr so one upload checks both tricks.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import io
import math
import re
import zipfile
import zlib
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Optional
from urllib.parse import urlsplit

from .. import forensics, qr_upi, triage
from ..common import build_risk
from ..sandbox_policy import risky_extension_in
from ..schemas import MediaForensics, MediaScanResponse, QrPayloadResult, RiskFlag, Severity
from . import qr_analyzer
from .url_analyzer import NestedTarget, inner_findings

MAX_MEDIA_BYTES = qr_upi.MAX_IMAGE_BYTES            # 5 MB, same cap as the QR upload
MAX_PIXELS = 36_000_000                              # decoding bigger images could exhaust memory (decompression bomb)
MAX_QR_IMAGE_BYTES = qr_upi.MAX_IMAGE_BYTES
MAX_CHUNKS = 20_000
MAX_METADATA_TEXT = 256 * 1024
MAX_ZIP_ENTRIES = 2000
MAX_LISTED_ENTRIES = 20


def _flag(code: str, severity: Severity, message: str, points: int) -> RiskFlag:
    return RiskFlag(code=code, severity=severity, message=message, points=points)


# --------------------------------------------------------------------------
# 1. What are these bytes, really?
# --------------------------------------------------------------------------
# (key, human label, class)
_BINARY_SIGNATURES: list[tuple[bytes, str, str, str]] = [
    (b"\x89PNG\r\n\x1a\n", "png", "PNG image", "image"),
    (b"\xff\xd8\xff", "jpeg", "JPEG image", "image"),
    (b"GIF87a", "gif", "GIF image", "image"),
    (b"GIF89a", "gif", "GIF image", "image"),
    (b"%PDF-", "pdf", "PDF document", "document"),
    (b"PK\x03\x04", "zip", "ZIP archive (also used by APK, JAR, DOCX, XLSX)", "archive"),
    (b"PK\x05\x06", "zip", "empty ZIP archive", "archive"),
    (b"7z\xbc\xaf\x27\x1c", "7z", "7-Zip archive", "archive"),
    (b"Rar!\x1a\x07", "rar", "RAR archive", "archive"),
    (b"\x1f\x8b\x08", "gzip", "GZIP archive", "archive"),
    (b"MZ", "exe", "Windows program (EXE/DLL)", "executable"),
    (b"\x7fELF", "elf", "Linux program (ELF)", "executable"),
    (b"\xca\xfe\xba\xbe", "macho", "Java class / macOS program", "executable"),
    (b"\xcf\xfa\xed\xfe", "macho", "macOS program", "executable"),
    (b"\xfe\xed\xfa\xce", "macho", "macOS program", "executable"),
    (b"\xfe\xed\xfa\xcf", "macho", "macOS program", "executable"),
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "ole", "Old Office / installer file (OLE)", "document"),
]
_IMAGE_KEYS = {"png", "jpeg", "gif", "webp", "bmp"}


def sniff_type(data: bytes) -> tuple[str, str, str]:
    """Return (key, label, class) from the first bytes. Class: image/document/archive/executable/script/unknown."""
    head = data[:16]
    if head[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "webp", "WebP image", "image"
    if head[:2] == b"BM" and len(data) > 26 and data[6:10] == b"\x00\x00\x00\x00":
        return "bmp", "BMP image", "image"
    for prefix, key, label, klass in _BINARY_SIGNATURES:
        if data.startswith(prefix):
            return key, label, klass
    text = data[:1024].lstrip(b"\xef\xbb\xbf \t\r\n\x00").lower()
    if text.startswith((b"<script", b"<?php", b"#!/", b"@echo off", b"powershell")):
        return "script", "Script file", "script"
    if text.startswith((b"<html", b"<!doctype html", b"<head", b"<body", b"<iframe")):
        return "html", "HTML page", "script"
    if text.startswith((b"<svg", b"<?xml")) and b"<svg" in text[:1024]:
        return "svg", "SVG image (can contain scripts)", "script"
    return "unknown", "unrecognised data", "unknown"


# extension -> real types that are acceptable for it
_EXT_EXPECTED: dict[str, set[str]] = {
    ".png": {"png"}, ".jpg": {"jpeg"}, ".jpeg": {"jpeg"}, ".jpe": {"jpeg"}, ".jfif": {"jpeg"}, ".gif": {"gif"},
    ".webp": {"webp"}, ".bmp": {"bmp"}, ".pdf": {"pdf"}, ".svg": {"svg"},
    ".zip": {"zip"}, ".apk": {"zip"}, ".jar": {"zip"}, ".docx": {"zip"}, ".xlsx": {"zip"}, ".pptx": {"zip"},
    ".odt": {"zip"}, ".ods": {"zip"}, ".7z": {"7z"}, ".rar": {"rar"}, ".gz": {"gzip"},
    ".doc": {"ole", "zip"}, ".xls": {"ole", "zip"}, ".ppt": {"ole", "zip"}, ".msi": {"ole"},
    ".exe": {"exe"}, ".dll": {"exe"}, ".scr": {"exe"},
    ".html": {"html"}, ".htm": {"html"},
}
_MIME_EXPECTED: dict[str, set[str]] = {
    "image/png": {"png"}, "image/jpeg": {"jpeg"}, "image/jpg": {"jpeg"}, "image/gif": {"gif"},
    "image/webp": {"webp"}, "image/bmp": {"bmp"}, "application/pdf": {"pdf"}, "image/svg+xml": {"svg"},
}
_PICTURE_DOC_EXT = {".png", ".jpg", ".jpeg", ".jpe", ".jfif", ".gif", ".webp", ".bmp", ".pdf", ".txt", ".doc", ".docx",
                    ".xls", ".xlsx", ".ppt", ".pptx", ".mp3", ".mp4"}
_DOUBLE_EXT_RISKY = {".exe", ".scr", ".apk", ".bat", ".cmd", ".js", ".jse", ".vbs", ".wsf", ".lnk", ".jar", ".msi", ".ps1",
                     ".com", ".hta", ".pif", ".dll"}
_RTL_CHARS = "‮‭‫⁧⁦⁨⁩"


def clean_filename(name: Optional[str]) -> Optional[str]:
    if not name:
        return None
    base = re.split(r"[\\/]", name)[-1]
    base = "".join(ch for ch in base if ch.isprintable() or ch in _RTL_CHARS)
    return base[:120] or None


def _extension(name: Optional[str]) -> Optional[str]:
    if not name or "." not in name:
        return None
    return "." + name.rsplit(".", 1)[-1].strip().lower()


# --------------------------------------------------------------------------
# 2. Image / document structure (find the REAL end of the file)
# --------------------------------------------------------------------------
@dataclass
class Structure:
    end: Optional[int] = None                       # offset just after the format's own end marker
    meta: list[bytes] = field(default_factory=list)  # text-like metadata (EXIF, XMP, comments, text chunks)
    inner: list[bytes] = field(default_factory=list)  # every non-pixel data block, searched for hidden programs
    dims: Optional[tuple[int, int]] = None
    anomalies: list[str] = field(default_factory=list)


def _inflate(blob: bytes, limit: int = 65536) -> bytes:
    try:
        return zlib.decompressobj().decompress(blob, limit)
    except zlib.error:
        return b""


def parse_png(d: bytes) -> Structure:
    s = Structure()
    if len(d) >= 24 and d[12:16] == b"IHDR":
        s.dims = (int.from_bytes(d[16:20], "big"), int.from_bytes(d[20:24], "big"))
    pos, count = 8, 0
    while pos + 12 <= len(d) and count < MAX_CHUNKS:
        count += 1
        length = int.from_bytes(d[pos:pos + 4], "big")
        ctype = d[pos + 4:pos + 8]
        end = pos + 12 + length
        if end > len(d):
            s.anomalies.append("A PNG block is cut short (the file is truncated or damaged).")
            return s
        body = d[pos + 8:pos + 8 + length]
        if ctype == b"IEND":
            if d[end - 4:end] != b"\xaeB`\x82":
                s.anomalies.append("The PNG end marker has a wrong checksum.")
            s.end = end
            return s
        if ctype == b"tEXt":
            s.meta.append(body)
        elif ctype == b"zTXt":
            nul = body.find(b"\x00")
            if nul >= 0:
                s.meta.append(body[:nul] + b"\x00" + _inflate(body[nul + 2:]))
        elif ctype == b"iTXt":
            nul = body.find(b"\x00")
            if nul >= 0 and len(body) > nul + 2:
                flag, rest = body[nul + 1], body[nul + 3:]
                parts = rest.split(b"\x00", 2)
                if len(parts) == 3:
                    s.meta.append(body[:nul] + b"\x00" + (_inflate(parts[2]) if flag == 1 else parts[2]))
        elif ctype == b"eXIf":
            s.meta.append(body)
        if ctype not in (b"IHDR", b"PLTE", b"IDAT"):
            s.inner.append(body)
        pos = end
    s.anomalies.append("The PNG has no proper end marker.")
    return s


_SOF = set(range(0xC0, 0xD0)) - {0xC4, 0xC8, 0xCC}


def parse_jpeg(d: bytes) -> Structure:
    s = Structure()
    n, pos, loops = len(d), 2, 0
    while pos < n and loops < 200_000:
        loops += 1
        if d[pos] != 0xFF:
            pos += 1
            continue
        while pos < n and d[pos] == 0xFF:
            pos += 1
        if pos >= n:
            break
        marker = d[pos]
        pos += 1
        if marker == 0xD9:
            s.end = pos
            return s
        if marker in (0x00, 0x01, 0xD8) or 0xD0 <= marker <= 0xD7:
            continue
        if pos + 2 > n:
            break
        seglen = int.from_bytes(d[pos:pos + 2], "big")
        if seglen < 2:
            s.anomalies.append("A JPEG block has an impossible size.")
            break
        seg = d[pos + 2:pos + seglen]
        if marker in _SOF and len(seg) >= 5 and s.dims is None:
            s.dims = (int.from_bytes(seg[3:5], "big"), int.from_bytes(seg[1:3], "big"))
        if 0xE0 <= marker <= 0xEF or marker == 0xFE:
            s.meta.append(seg)
            s.inner.append(seg)
        pos += seglen
        if marker == 0xDA:  # start of scan: skip the entropy-coded pixel data quickly
            while True:
                pos = d.find(b"\xff", pos)
                if pos < 0 or pos + 1 >= n:
                    pos = n
                    break
                nxt = d[pos + 1]
                if nxt == 0x00 or 0xD0 <= nxt <= 0xD7:
                    pos += 2
                elif nxt == 0xFF:
                    pos += 1
                else:
                    break
    # damaged structure: fall back to the last EOI marker
    last = d.rfind(b"\xff\xd9")
    if last > 0:
        s.anomalies.append("The JPEG structure is damaged; its end was estimated.")
        s.end = last + 2
    else:
        s.anomalies.append("The JPEG has no end marker.")
    return s


def _gif_subblocks(d: bytes, pos: int) -> tuple[bytes, int]:
    out = bytearray()
    while pos < len(d):
        size = d[pos]
        pos += 1
        if size == 0:
            return bytes(out), pos
        out += d[pos:pos + size]
        pos += size
    return bytes(out), pos


def parse_gif(d: bytes) -> Structure:
    s = Structure()
    if len(d) < 13:
        s.anomalies.append("The GIF is too short.")
        return s
    s.dims = (int.from_bytes(d[6:8], "little"), int.from_bytes(d[8:10], "little"))
    pos = 13 + (3 * 2 ** ((d[10] & 7) + 1) if d[10] & 0x80 else 0)
    steps = 0
    while pos < len(d) and steps < MAX_CHUNKS:
        steps += 1
        block = d[pos]
        if block == 0x3B:
            s.end = pos + 1
            return s
        if block == 0x21 and pos + 2 <= len(d):
            label = d[pos + 1]
            data, pos = _gif_subblocks(d, pos + 2)
            if label in (0xFE, 0xFF):
                s.meta.append(data)
                s.inner.append(data)
        elif block == 0x2C and pos + 10 <= len(d):
            flags = d[pos + 9]
            pos += 10 + (3 * 2 ** ((flags & 7) + 1) if flags & 0x80 else 0) + 1
            _, pos = _gif_subblocks(d, pos)
        else:
            s.anomalies.append("The GIF structure is damaged.")
            return s
    s.anomalies.append("The GIF has no end marker.")
    return s


def parse_webp(d: bytes) -> Structure:
    s = Structure()
    declared = int.from_bytes(d[4:8], "little") + 8
    if declared > len(d):
        s.anomalies.append("The WebP is cut short.")
        declared = len(d)
    s.end = declared
    pos, steps = 12, 0
    while pos + 8 <= declared and steps < MAX_CHUNKS:
        steps += 1
        fourcc, size = d[pos:pos + 4], int.from_bytes(d[pos + 4:pos + 8], "little")
        body = d[pos + 8:pos + 8 + size]
        if fourcc == b"VP8X" and len(body) >= 10:
            s.dims = (int.from_bytes(body[4:7], "little") + 1, int.from_bytes(body[7:10], "little") + 1)
        if fourcc in (b"EXIF", b"XMP "):
            s.meta.append(body)
        if fourcc not in (b"VP8 ", b"VP8L", b"VP8X", b"ANIM", b"ANMF", b"ALPH"):
            s.inner.append(body)
        pos += 8 + size + (size & 1)
    return s


def parse_bmp(d: bytes) -> Structure:
    s = Structure()
    declared = int.from_bytes(d[2:6], "little")
    if len(d) >= 26:
        s.dims = (int.from_bytes(d[18:22], "little", signed=True), abs(int.from_bytes(d[22:26], "little", signed=True)))
    if 54 <= declared <= len(d):
        s.end = declared
    return s


def parse_pdf(d: bytes) -> Structure:
    s = Structure()
    last = d.rfind(b"%%EOF")
    if last >= 0:
        s.end = last + 5
        while s.end < len(d) and d[s.end] in b"\r\n \t\x00":
            s.end += 1
    else:
        s.anomalies.append("The PDF has no end marker.")
    return s


_PARSERS = {"png": parse_png, "jpeg": parse_jpeg, "gif": parse_gif, "webp": parse_webp, "bmp": parse_bmp, "pdf": parse_pdf}


def image_dimensions(data: bytes) -> Optional[tuple[int, int]]:
    """Width/height from the file header alone (no pixel decoding). Used to refuse decompression bombs."""
    key = sniff_type(data)[0]
    parser = {"png": parse_png, "jpeg": parse_jpeg, "gif": parse_gif, "webp": parse_webp, "bmp": parse_bmp}.get(key)
    return parser(data).dims if parser else None


def too_many_pixels(data: bytes) -> bool:
    dims = image_dimensions(data)
    return bool(dims and dims[0] * dims[1] > MAX_PIXELS)


# --------------------------------------------------------------------------
# 3. Hidden programs, archives and scripts inside a block of bytes
# --------------------------------------------------------------------------
@dataclass(frozen=True)
class Signature:
    label: str
    klass: str       # "executable" | "archive" | "script"
    offset: int


_SCRIPT_TOKENS = (b"<script", b"<?php", b"#!/bin/", b"#!/usr/", b"powershell", b"cmd.exe", b"<html", b"javascript:",
                  b"wscript.shell", b"-encodedcommand", b"mshta", b"eval(")
_B64_EXE = re.compile(rb"TVqQAAMA|TVpQAAIA|TVoAAAAA|UEsDBBQA")


def find_signatures(blob: bytes, limit: int = 8_000_000) -> list[Signature]:
    blob = blob[:limit]
    found: list[Signature] = []

    pos, hits = blob.find(b"MZ"), 0
    while pos >= 0 and hits < 64:
        hits += 1
        e_lfanew = int.from_bytes(blob[pos + 0x3C:pos + 0x40], "little") if pos + 0x40 <= len(blob) else 0
        valid_pe = 0 < e_lfanew <= 0x10000 and blob[pos + e_lfanew:pos + e_lfanew + 4] == b"PE\x00\x00"
        if valid_pe or (pos == 0 and len(blob) >= 2):
            found.append(Signature("a Windows program (EXE/DLL)", "executable", pos))
            break
        pos = blob.find(b"MZ", pos + 2)

    for needle, label, klass in ((b"\x7fELF", "a Linux program", "executable"),
                                 (b"7z\xbc\xaf\x27\x1c", "a 7-Zip archive", "archive"),
                                 (b"Rar!\x1a\x07", "a RAR archive", "archive")):
        i = blob.find(needle)
        if i >= 0:
            found.append(Signature(label, klass, i))

    i = blob.find(b"PK\x03\x04")
    while i >= 0:
        method = int.from_bytes(blob[i + 8:i + 10], "little")
        if method in (0, 8, 9, 12, 14, 93, 95, 98) and blob[i + 4] <= 63:   # plausible ZIP local header
            found.append(Signature("a ZIP archive (could be an Android app)", "archive", i))
            break
        i = blob.find(b"PK\x03\x04", i + 4)
    if blob[:3] == b"\x1f\x8b\x08":
        found.append(Signature("a compressed archive", "archive", 0))

    lowered = blob[:65536].lower()
    for token in _SCRIPT_TOKENS:
        i = lowered.find(token)
        if i >= 0:
            found.append(Signature("a script", "script", i))
            break
    m = _B64_EXE.search(blob)
    if m:
        found.append(Signature("an encoded (base64) program or archive", "executable", m.start()))
    return found


def entropy(blob: bytes) -> float:
    if not blob:
        return 0.0
    sample = blob[:1_000_000]
    n = len(sample)
    return -sum((c / n) * math.log2(c / n) for c in Counter(sample).values())


_FTYP = re.compile(rb"^.{4}ftyp", re.DOTALL)


def trailing_flags(trailing: bytes, container: str) -> tuple[list[RiskFlag], Optional[str], Optional[float]]:
    """Judge the bytes after a file's own end marker."""
    flags: list[RiskFlag] = []
    tail = trailing.rstrip(b"\x00\r\n \t")
    if len(tail) < 8:
        return flags, None, None
    ent = round(entropy(tail), 2)
    motion = bool(_FTYP.match(tail[:12])) or tail.endswith(b"SEFT") or b"MotionPhoto" in tail[-512:]
    sigs = find_signatures(tail)

    worst = next((s for s in sigs if s.klass in ("executable", "archive")), None) or (sigs[0] if sigs else None)
    if worst:
        severe = worst.klass in ("executable", "archive")
        flags.append(_flag(
            "POLYGLOT_APPENDED_PAYLOAD", Severity.CRITICAL if severe else Severity.HIGH,
            f"Hidden data was found after the end of this {container}, and it contains {worst.label}. "
            "A genuine picture or document never has this; it is a trick to smuggle malware past scanners.",
            80 if severe else 55))
        return flags, worst.label, ent

    if motion:
        flags.append(_flag("MOTION_PHOTO_TRAILER", Severity.INFO,
                           "This photo carries an attached video clip (a 'motion photo'), which is normal for some phones.", 0))
        return flags, "a motion-photo video clip", ent
    if ent >= 7.2 and len(tail) >= 512:
        flags.append(_flag("HIDDEN_ENCRYPTED_BLOB", Severity.HIGH,
                           f"{len(tail):,} bytes of scrambled (encrypted or compressed) data are tucked after the end of this "
                           f"{container}. That can hide a payload.", 40))
        return flags, "scrambled data", ent
    if len(tail) >= 1024:
        flags.append(_flag("TRAILING_DATA", Severity.MEDIUM,
                           f"{len(tail):,} extra bytes follow the end of this {container}, which normal files do not have.", 22))
        return flags, "extra data", ent
    flags.append(_flag("TRAILING_DATA", Severity.LOW,
                       f"A small amount of extra data ({len(tail)} bytes) follows the end of this {container}.", 6))
    return flags, "a few extra bytes", ent


# --------------------------------------------------------------------------
# 4. Metadata script / link inspection
# --------------------------------------------------------------------------
_PRINTABLE = re.compile(rb"[\x20-\x7e\t\r\n]{6,}")
_URL = re.compile(r"(?i)\b(?:https?://|ftp://)[^\s\"'<>\\)\]}]{4,300}")
_B64 = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{60,}={0,2}(?![A-Za-z0-9+/=])")
_BENIGN_NAMESPACE_HOSTS = frozenset({
    "ns.adobe.com", "www.w3.org", "purl.org", "ns.useplus.org", "iptc.org", "www.iptc.org", "ns.microsoft.com",
    "www.aiim.org", "www.color.org", "ns.apple.com", "cipa.jp", "www.cipa.jp", "ns.exiftool.org", "ns.exiftool.ca",
    "ns.google.com", "www.npes.org", "prismstandard.org", "www.prismstandard.org", "www.xmp.com", "ns.nikon.com",
    "ns.canon.com", "ns.sony.com", "ns.samsung.com",
})
_SCRIPT_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"(?i)javascript\s*:"), "a javascript: link"),
    (re.compile(r"(?i)<\s*script\b"), "a <script> tag"),
    (re.compile(r"(?i)\bpowershell(?:\.exe)?\b"), "a PowerShell command"),
    (re.compile(r"(?i)\bcmd(?:\.exe)?\s*/[ck]\b|\bcmd\.exe\b"), "a Windows command prompt call (cmd.exe)"),
    (re.compile(r"\beval\s*\("), "an eval( call"),
    (re.compile(r"(?i)\b(?:wscript|cscript|mshta|certutil|bitsadmin|regsvr32|rundll32)\b"), "a Windows scripting tool"),
    (re.compile(r"(?i)Invoke-(?:Expression|WebRequest)|FromBase64String|\biex\s*\(|-enc(?:odedcommand)?\s+[A-Za-z0-9+/=]{10,}"),
     "an encoded PowerShell command"),
    (re.compile(r"(?i)\bon(?:load|error|click)\s*=\s*[\"']?"), "an event-handler script"),
]
_B64_SUSPECT = re.compile(r"(?i)powershell|cmd\.exe|https?://|eval\(|<script|invoke-|frombase64|wscript|mshta|certutil")


def metadata_text(chunks: list[bytes]) -> str:
    parts: list[str] = []
    total = 0
    for chunk in chunks:
        for run in _PRINTABLE.findall(chunk):
            text = run.decode("latin-1")
            parts.append(text)
            total += len(text)
            if total > MAX_METADATA_TEXT:
                return "\n".join(parts)
    return "\n".join(parts)


def metadata_flags(chunks: list[bytes]) -> tuple[list[RiskFlag], list[str]]:
    """Flags + the (non-boilerplate) links found in a photo's / file's hidden text. Nothing is executed."""
    text = metadata_text(chunks)
    flags: list[RiskFlag] = []
    if not text:
        return flags, []

    found = [label for pattern, label in _SCRIPT_PATTERNS if pattern.search(text)]
    if found:
        flags.append(_flag("METADATA_SCRIPT", Severity.HIGH,
                           "The picture's hidden information (metadata) contains " + ", ".join(found[:3])
                           + ". Photos have no reason to carry commands or scripts.", 45))

    for candidate in _B64.findall(text)[:20]:
        try:
            raw = base64.b64decode(candidate + "=" * (-len(candidate) % 4), validate=True)
        except (binascii.Error, ValueError):
            continue
        if raw[:2] == b"MZ" or raw[:4] == b"PK\x03\x04" or raw[:4] == b"\x7fELF":
            flags.append(_flag("METADATA_ENCODED_PAYLOAD", Severity.CRITICAL,
                               "The hidden information holds an encoded program or archive.", 70))
            break
        decoded = raw.decode("utf-16-le", "ignore") if raw[1:2] == b"\x00" else raw.decode("latin-1")
        printable = sum(ch.isprintable() or ch in "\r\n\t" for ch in decoded) / max(1, len(decoded))
        if printable > 0.85 and _B64_SUSPECT.search(decoded):
            flags.append(_flag("METADATA_ENCODED_PAYLOAD", Severity.HIGH,
                               "The hidden information holds an encoded (base64) command or web address.", 45))
            break

    links: list[str] = []
    for match in _URL.findall(text):
        url = match.rstrip(".,;:")
        host = (urlsplit(url).hostname or "").lower()
        if host and host not in _BENIGN_NAMESPACE_HOSTS and url not in links:
            links.append(url[:300])
        if len(links) >= 10:
            break
    if links:
        flags.append(_flag("METADATA_LINK", Severity.LOW,
                           f"The hidden information contains {len(links)} web address(es). Photos rarely need to.", 6))
    return flags, links


# --------------------------------------------------------------------------
# 5. Containers: ZIP / APK / Office, PDF, SVG / HTML
# --------------------------------------------------------------------------
_EXEC_NAME = re.compile(r"(?i)\.(?:exe|dll|scr|bat|cmd|ps1|vbs|vbe|js|jse|wsf|lnk|msi|jar|apk|hta|com|pif|reg)$")


def _printable_name(name: str) -> str:
    return "".join(c if c.isprintable() else "?" for c in name)[:80]


def inspect_zip(data: bytes) -> tuple[list[RiskFlag], list[str], bool]:
    """Read the file LIST only (never extract). Returns (flags, sample_entries, is_apk)."""
    flags: list[RiskFlag] = []
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
        infos = zf.infolist()[:MAX_ZIP_ENTRIES]
    except (zipfile.BadZipFile, ValueError, OSError, NotImplementedError):
        return flags, [], False
    names = [i.filename for i in infos]
    lowered = [n.lower() for n in names]
    is_apk = "androidmanifest.xml" in lowered and any(n.endswith(".dex") for n in lowered)
    entries = [_printable_name(n) for n in names[:MAX_LISTED_ENTRIES]]

    if is_apk:
        flags.append(_flag("ANDROID_APP_FILE", Severity.HIGH,
                           "This file is an Android app installer (APK). Fake banking, KYC and 'refund' apps are a leading way "
                           "scammers read your OTPs and empty your account.", 55))
    execs = [n for n in names if _EXEC_NAME.search(n) and not (is_apk and n.lower().endswith((".dex",)))]
    if execs and not is_apk:
        flags.append(_flag("ARCHIVE_CONTAINS_EXECUTABLE", Severity.HIGH,
                           f"This archive contains program or script files ({_printable_name(execs[0])}"
                           f"{' and more' if len(execs) > 1 else ''}).", 50))
    if any(n.endswith("vbaproject.bin") for n in lowered):
        flags.append(_flag("OFFICE_MACRO", Severity.HIGH,
                           "This Office file contains macros (automatic programs), a classic way to install malware.", 45))
    if any(i.flag_bits & 0x1 for i in infos):
        flags.append(_flag("ARCHIVE_PASSWORD_PROTECTED", Severity.MEDIUM,
                           "This archive is password-protected, which hides its contents from virus scanners. "
                           "Scammers often send the password in the message.", 25))
    total = sum(i.file_size for i in infos)
    packed = max(1, sum(i.compress_size for i in infos))
    if total > 1_000_000_000 or (total > 50_000_000 and total / packed > 200):
        flags.append(_flag("ARCHIVE_BOMB_RISK", Severity.MEDIUM,
                           "This archive would expand to an enormous size (a 'zip bomb'). It was not opened.", 25))
    return flags, entries, is_apk


_PDF_NAME_HEX = re.compile(rb"#([0-9A-Fa-f]{2})")
_PDF_URI = re.compile(rb"/URI\s*\((https?://[^)\s]{4,300})\)")


def inspect_pdf(data: bytes) -> tuple[list[RiskFlag], list[str], list[str]]:
    """Look for active content in the raw PDF. Returns (flags, feature names, links)."""
    body = _PDF_NAME_HEX.sub(lambda m: bytes([int(m.group(1), 16)]), data[:MAX_MEDIA_BYTES])   # /J#61vaScript -> /JavaScript
    features: list[str] = []
    for token, label in ((b"/JavaScript", "JavaScript"), (b"/JS", "JavaScript"), (b"/Launch", "program launch"),
                         (b"/OpenAction", "automatic action on open"), (b"/AA", "automatic action"),
                         (b"/EmbeddedFile", "embedded file"), (b"/SubmitForm", "form submission"), (b"/RichMedia", "rich media")):
        if re.search(re.escape(token) + rb"(?![A-Za-z])", body) and label not in features:
            features.append(label)
    flags: list[RiskFlag] = []
    if "program launch" in features:
        flags.append(_flag("PDF_ACTIVE_CONTENT", Severity.HIGH, "This PDF can launch programs when opened.", 55))
    elif "JavaScript" in features and ("automatic action on open" in features or "automatic action" in features):
        flags.append(_flag("PDF_ACTIVE_CONTENT", Severity.HIGH, "This PDF runs JavaScript automatically when opened.", 45))
    elif "JavaScript" in features or "embedded file" in features or "rich media" in features:
        flags.append(_flag("PDF_ACTIVE_CONTENT", Severity.MEDIUM,
                           "This PDF contains " + " and ".join(f for f in features if f in ("JavaScript", "embedded file", "rich media"))
                           + ", which genuine statements and bills rarely need.", 25))
    links = [m.decode("latin-1") for m in _PDF_URI.findall(body)][:5]
    return flags, features, list(dict.fromkeys(links))


_ACTIVE_HTML = re.compile(r"(?i)<\s*script\b|\bon(?:load|error|click|mouseover)\s*=|javascript\s*:|<\s*iframe\b|<\s*foreignobject\b|"
                          r"data:text/html|\batob\s*\(|document\.write|window\.location|\beval\s*\(")
_PASSWORD_FIELD = re.compile(r"(?i)type\s*=\s*[\"']?password")


def inspect_script_file(data: bytes, key: str) -> tuple[list[RiskFlag], list[str]]:
    text = data[:512_000].decode("utf-8", "ignore")
    flags: list[RiskFlag] = []
    if _ACTIVE_HTML.search(text) or key == "script":
        what = {"svg": "this picture file", "html": "this web page file"}.get(key, "this file")
        flags.append(_flag("ACTIVE_SCRIPT_IN_FILE", Severity.HIGH,
                           f"Active script code was found inside {what}. A real image or attachment does not run code when opened.", 60))
    if key == "html":
        if _PASSWORD_FIELD.search(text):
            flags.append(_flag("HTML_LOGIN_FORM", Severity.HIGH,
                               "This web page file contains a password box, which is how fake-login attachments steal passwords.", 50))
        else:
            flags.append(_flag("HTML_ATTACHMENT", Severity.MEDIUM,
                               "A web page sent as a file is a common way to deliver fake login pages.", 30))
    links = []
    for url in _URL.findall(text):
        host = (urlsplit(url.rstrip(".,;:")).hostname or "").lower()
        if host and host not in _BENIGN_NAMESPACE_HOSTS and url not in links:
            links.append(url[:300])
        if len(links) >= 5:
            break
    return flags, links


# --------------------------------------------------------------------------
# Orchestration
# --------------------------------------------------------------------------
def _type_mismatch(claimed_ext: Optional[str], claimed_mime: Optional[str], key: str, label: str,
                   klass: str) -> Optional[RiskFlag]:
    expected: Optional[set[str]] = _EXT_EXPECTED.get(claimed_ext or "")
    claimed_as = f"'{claimed_ext}'" if claimed_ext else None
    if expected is None:
        mime = (claimed_mime or "").split(";")[0].strip().lower()
        expected = _MIME_EXPECTED.get(mime)
        claimed_as = f"'{mime}'" if expected else None
    if expected is None or key in expected:
        return None
    if klass == "executable":
        return _flag("MEDIA_TYPE_MISMATCH", Severity.CRITICAL,
                     f"This file is named like a normal file ({claimed_as}) but is really {label}. "
                     "That is a classic way to disguise malware as a photo or document.", 80)
    if klass in ("archive", "script"):
        return _flag("MEDIA_TYPE_MISMATCH", Severity.HIGH,
                     f"This file is named like a picture or document ({claimed_as}) but is really {label}. "
                     "Scammers rename installers and archives to hide what they are.", 65)
    if key in _IMAGE_KEYS and (expected & _IMAGE_KEYS):
        return _flag("MEDIA_TYPE_MISMATCH", Severity.LOW,
                     f"The file name says {claimed_as} but the content is a {label}. Harmless in itself, but unusual.", 6)
    if key == "unknown":
        return _flag("MEDIA_TYPE_MISMATCH", Severity.MEDIUM,
                     f"This file is named {claimed_as} but does not look like a real file of that kind (damaged or disguised).", 25)
    return _flag("MEDIA_TYPE_MISMATCH", Severity.MEDIUM,
                 f"This file is named {claimed_as} but is really {label}.", 25)


def _filename_flags(name: Optional[str]) -> list[RiskFlag]:
    if not name:
        return []
    flags: list[RiskFlag] = []
    if any(ch in name for ch in _RTL_CHARS):
        flags.append(_flag("FILENAME_SPOOFING", Severity.HIGH,
                           "The file name contains hidden direction-control characters that can make 'gpj.exe' display as 'exe.jpg'.", 45))
    parts = name.lower().rsplit(".", 2)
    if len(parts) == 3 and "." + parts[1] in _PICTURE_DOC_EXT and "." + parts[2] in _DOUBLE_EXT_RISKY:
        flags.append(_flag("DOUBLE_EXTENSION", Severity.HIGH,
                           f"The file name ends in two extensions ('.{parts[1]}.{parts[2]}'): it pretends to be a "
                           f"'.{parts[1]}' but is really a '.{parts[2]}' program.", 50))
    return flags


def _links_to_flags(links: list[str], where: str) -> list[RiskFlag]:
    if not links:
        return []
    targets = [NestedTarget(u, 1, where) for u in links[:3]]
    flags, _ = inner_findings("https://safelink.invalid/", targets)
    return flags


def analyze_media(data: bytes, filename: Optional[str] = None, content_type: Optional[str] = None) -> MediaScanResponse:
    """Inspect one uploaded file (bytes only; nothing is written anywhere). Raises ValueError for empty / oversized input."""
    if not data:
        raise ValueError("The uploaded file is empty.")
    if len(data) > MAX_MEDIA_BYTES:
        raise ValueError(f"File is too large (limit {MAX_MEDIA_BYTES // (1024 * 1024)} MB).")

    name = clean_filename(filename)
    ext = _extension(name)
    key, label, klass = sniff_type(data)
    flags: list[RiskFlag] = _filename_flags(name)
    notes: list[str] = []

    mismatch = _type_mismatch(ext, content_type, key, label, klass)
    if mismatch:
        flags.append(mismatch)
    if klass == "executable" and not mismatch:
        flags.append(_flag("EXECUTABLE_FILE", Severity.CRITICAL,
                           f"This file is {label}, not a picture or document. Never open programs received in messages.", 70))
    elif not mismatch and not any(f.code == "ANDROID_APP_FILE" for f in flags):
        risky = risky_extension_in(name or "")
        if risky and klass != "executable":
            flags.append(_flag("RISKY_FILE_TYPE", Severity.HIGH,
                               f"'{risky}' files are programs or installers, a common way scams install malware.", 50))

    structure = _PARSERS[key](data) if key in _PARSERS else Structure()
    container = {"pdf": "document"}.get(key, "image")
    trailing = b""
    trailing_kind: Optional[str] = None
    ent: Optional[float] = None
    if structure.end is not None and structure.end < len(data):
        trailing = data[structure.end:]
        t_flags, trailing_kind, ent = trailing_flags(trailing, container)
        flags.extend(t_flags)
    notes.extend(structure.anomalies[:3])

    # programs / archives hidden in metadata blocks (not pixel data)
    for block in structure.inner[:200]:
        sigs = [s for s in find_signatures(block) if s.klass in ("executable", "archive")]
        if sigs:
            flags.append(_flag("EMBEDDED_PAYLOAD_IN_METADATA", Severity.CRITICAL,
                               f"The hidden information blocks inside this {container} contain {sigs[0].label}.", 75))
            break

    meta_links: list[str] = []
    if structure.meta:
        m_flags, meta_links = metadata_flags(structure.meta)
        flags.extend(m_flags)
        flags.extend(_links_to_flags(meta_links, "the picture's hidden information"))

    archive_entries: list[str] = []
    pdf_features: list[str] = []
    if key == "zip":
        z_flags, archive_entries, _ = inspect_zip(data)
        flags.extend(z_flags)
    elif key in ("7z", "rar", "gzip"):
        flags.append(_flag("ARCHIVE_UNINSPECTED", Severity.LOW,
                           f"This is {label}; its contents cannot be listed here, so it cannot be vouched for.", 10))
    elif key == "pdf":
        p_flags, pdf_features, pdf_links = inspect_pdf(data)
        flags.extend(p_flags)
        meta_links = list(dict.fromkeys(meta_links + pdf_links))
        flags.extend(_links_to_flags(pdf_links, "the PDF"))
    elif key in ("html", "svg", "script"):
        s_flags, s_links = inspect_script_file(data, key)
        flags.extend(s_flags)
        meta_links = list(dict.fromkeys(meta_links + s_links))
        flags.extend(_links_to_flags(s_links, "the file"))

    # QR codes (images only)
    qr_results: list[QrPayloadResult] = []
    if key in _IMAGE_KEYS:
        if structure.dims and structure.dims[0] * structure.dims[1] > MAX_PIXELS:
            flags.append(_flag("IMAGE_TOO_LARGE_TO_DECODE", Severity.LOW,
                               "This image has very large dimensions, so it was not scanned for QR codes.", 10))
        elif len(data) <= MAX_QR_IMAGE_BYTES:
            try:
                qr_results = qr_analyzer.process_qr(data)
            except qr_upi.QRDecodeError:
                qr_results = []                       # no QR code in this picture: perfectly normal
            except Exception:                          # never let a decoder problem hide the malware findings
                notes.append("The QR check could not be completed for this image.")

    qr_flags: list[RiskFlag] = []
    if qr_results:
        worst = max(qr_results, key=lambda r: r.risk.risk_score)
        qr_flags = [f for f in worst.risk.flags if f.code != "NO_RED_FLAGS"]
        if len(qr_results) > 1:
            qr_flags.append(_flag("MULTIPLE_QR_CODES", Severity.MEDIUM,
                                  f"This image contains {len(qr_results)} QR codes. A fake one may be pasted over a real one.", 10))

    media_flags = [f for f in flags if f.code != "NO_RED_FLAGS"]
    risk = build_risk(media_flags + qr_flags)

    response = MediaScanResponse(
        filename=name,
        size_bytes=len(data),
        sha256=hashlib.sha256(data).hexdigest(),
        forensics=MediaForensics(
            detected_type=key, detected_label=label, claimed_extension=ext,
            claimed_mime=((content_type or "").split(";")[0].strip().lower()[:80] or None),
            image_width=structure.dims[0] if structure.dims else None,
            image_height=structure.dims[1] if structure.dims else None,
            trailing_bytes=len(trailing.rstrip(b"\x00\r\n \t")) if trailing else 0,
            trailing_entropy=ent, trailing_kind=trailing_kind, metadata_links=meta_links[:10],
            archive_entries=archive_entries, pdf_features=pdf_features, notes=notes,
        ),
        qr_count=len(qr_results),
        qr_results=qr_results,
        risk=risk,
        scanned_at=datetime.now(timezone.utc),
    )
    response.triage = triage.triage_media(response, media_flags)
    return response
