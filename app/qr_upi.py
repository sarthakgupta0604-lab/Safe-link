"""qr_upi.py - decode QR images and run forensic checks on UPI payment links.

Pipeline:
    image bytes -> decode_qr_image() -> payload strings
    "upi://pay?..." -> analyze_upi_payload() -> parsed fields + risk flags
"""
from __future__ import annotations

import logging
import re
from decimal import Decimal, InvalidOperation
from typing import Literal, Optional
from urllib.parse import parse_qsl, urlsplit

import cv2
import numpy as np
from rapidfuzz import fuzz
from rapidfuzz.distance import Levenshtein

from .common import bait_flags, find_bait_terms, format_inr
from .schemas import RiskFlag, Severity, UpiAnalysis, UpiDetails, VpaAnalysis

logger = logging.getLogger("safelink.qr_upi")

try:  # pyzbar needs the native libzbar; degrade gracefully to OpenCV if it is missing.
    from pyzbar import pyzbar as _pyzbar
except (ImportError, OSError) as _exc:  # pragma: no cover - environment dependent
    _pyzbar = None
    logger.warning("pyzbar unavailable (%s); falling back to OpenCV's QR decoder only.", _exc)

MAX_IMAGE_BYTES = 5 * 1024 * 1024
MAX_IMAGE_SIDE = 2000
MAX_PAYLOAD_CHARS = 4096
MAX_PAYLOADS = 10


class QRDecodeError(Exception):
    """Raised when an image cannot be read or contains no QR code."""


class UpiParseError(ValueError):
    """Raised when a payload is not a parseable upi:// link."""


# --------------------------------------------------------------------------
# UPI handle (PSP) knowledge
# --------------------------------------------------------------------------
# The five handles named in the brief come first so they win ties when matching.
PRIORITY_HANDLES: tuple[str, ...] = ("oksbi", "ybl", "paytm", "axl", "okicici")

# Commonly seen real handles. Not exhaustive - unknown handles only get a LOW flag.
_OTHER_HANDLES: tuple[str, ...] = (
    "okaxis", "okhdfcbank", "ibl", "apl", "upi", "sbi", "icici", "hdfcbank", "axisbank",
    "pnb", "boi", "cnrb", "unionbank", "kotak", "yesbank", "idfcbank", "indus", "rbl",
    "aubank", "fbl", "barodampay", "ikwik", "freecharge", "airtel", "postbank", "dbs",
    "hsbc", "uboi", "allbank", "cbin", "jupiteraxis", "waicici", "wahdfcbank", "waaxis",
    "wasbi", "jio", "fam", "slice", "pthdfc", "ptaxis", "ptsbi", "ptyes",
)
KNOWN_HANDLES: tuple[str, ...] = PRIORITY_HANDLES + tuple(h for h in _OTHER_HANDLES if h not in PRIORITY_HANDLES)
_KNOWN_SET = frozenset(KNOWN_HANDLES)

_VPA_RE = re.compile(
    r"^(?P<local>[A-Za-z0-9][A-Za-z0-9._\-]{0,99})@(?P<handle>[A-Za-z][A-Za-z0-9.]{1,63})$"
)

_AUTHORITY_RE = re.compile(
    r"\b(rbi|npci|income\s*tax|govt|government|police|cyber\s*cell|customer\s*care|"
    r"help\s*desk|support|official|bank|sbi|hdfc|icici|axis|paytm|phonepe|kyc)\b",
    re.IGNORECASE,
)

LARGE_AMOUNT_INR = 10_000


# --------------------------------------------------------------------------
# QR decoding
# --------------------------------------------------------------------------
def _to_bgr_uint8(img: np.ndarray) -> np.ndarray:
    """Normalise whatever imdecode returned to an 8-bit, 3-channel BGR image on white."""
    if img.dtype == np.uint16:
        img = (img / 257).astype(np.uint8)
    elif img.dtype != np.uint8:
        img = cv2.convertScaleAbs(img)

    if img.ndim == 2:
        return cv2.cvtColor(img, cv2.COLOR_GRAY2BGR)
    if img.shape[2] == 4:  # composite transparency onto white, otherwise it becomes black
        alpha = img[:, :, 3:4].astype(np.float32) / 255.0
        rgb = img[:, :, :3].astype(np.float32)
        return (rgb * alpha + 255.0 * (1.0 - alpha)).astype(np.uint8)
    return img[:, :, :3]


def _iter_variants(bgr: np.ndarray):
    """Yield grayscale variants that often rescue hard-to-read QR codes."""
    gray = cv2.cvtColor(bgr, cv2.COLOR_BGR2GRAY)
    yield gray
    if max(gray.shape[:2]) < 700:
        yield cv2.resize(gray, None, fx=2, fy=2, interpolation=cv2.INTER_CUBIC)
    yield cv2.createCLAHE(clipLimit=2.0, tileGridSize=(8, 8)).apply(gray)
    yield cv2.adaptiveThreshold(gray, 255, cv2.ADAPTIVE_THRESH_GAUSSIAN_C, cv2.THRESH_BINARY, 31, 10)
    _, otsu = cv2.threshold(gray, 0, 255, cv2.THRESH_BINARY + cv2.THRESH_OTSU)
    yield otsu
    yield cv2.bitwise_not(gray)  # light-on-dark QR codes


def _clean_payload(raw: bytes | str) -> str:
    text = raw.decode("utf-8", errors="replace") if isinstance(raw, bytes) else raw
    return text.replace("\x00", "").strip()[:MAX_PAYLOAD_CHARS]


def _decode_pyzbar(gray: np.ndarray) -> list[str]:
    if _pyzbar is None:
        return []
    try:
        symbols = _pyzbar.decode(gray, symbols=[_pyzbar.ZBarSymbol.QRCODE])
    except Exception:  # pyzbar can raise assorted errors on odd inputs
        logger.debug("pyzbar failed on a variant", exc_info=True)
        return []
    return [p for p in (_clean_payload(s.data) for s in symbols) if p]


def _decode_opencv(gray: np.ndarray) -> list[str]:
    found: list[str] = []
    detector = cv2.QRCodeDetector()
    try:
        ok, infos, _pts, _straight = detector.detectAndDecodeMulti(gray)
        if ok:
            found.extend(p for p in (_clean_payload(t) for t in infos) if p)
    except (cv2.error, AttributeError, ValueError):
        logger.debug("OpenCV multi-decode failed", exc_info=True)
    if not found:
        try:
            text, _pts, _straight = detector.detectAndDecode(gray)
            if text:
                found.append(_clean_payload(text))
        except (cv2.error, ValueError):
            logger.debug("OpenCV single-decode failed", exc_info=True)
    return found


def decode_qr_image(image_bytes: bytes) -> list[str]:
    """Decode every QR code in an image. Raises QRDecodeError on failure."""
    if not image_bytes:
        raise QRDecodeError("The uploaded file is empty.")
    if len(image_bytes) > MAX_IMAGE_BYTES:
        raise QRDecodeError(f"Image is too large (limit {MAX_IMAGE_BYTES // (1024 * 1024)} MB).")

    try:
        arr = np.frombuffer(image_bytes, dtype=np.uint8)
        raw = cv2.imdecode(arr, cv2.IMREAD_UNCHANGED)
    except cv2.error as exc:
        raise QRDecodeError("The file could not be read as an image.") from exc
    if raw is None or raw.size == 0:
        raise QRDecodeError("The file is not a valid PNG/JPEG/WebP/BMP image.")

    bgr = _to_bgr_uint8(raw)
    h, w = bgr.shape[:2]
    longest = max(h, w)
    if longest > MAX_IMAGE_SIDE:
        scale = MAX_IMAGE_SIDE / longest
        bgr = cv2.resize(bgr, None, fx=scale, fy=scale, interpolation=cv2.INTER_AREA)

    payloads: list[str] = []
    variants = list(_iter_variants(bgr))
    for gray in variants:
        for p in _decode_pyzbar(gray):
            if p not in payloads:
                payloads.append(p)
        if len(payloads) >= MAX_PAYLOADS:
            break

    if not payloads:
        for gray in variants[:2]:
            for p in _decode_opencv(gray):
                if p not in payloads:
                    payloads.append(p)

    if not payloads:
        raise QRDecodeError(
            "No QR code could be found in this image. Try a sharper, well-lit, "
            "straight-on photo with the whole code visible."
        )
    return payloads[:MAX_PAYLOADS]


def classify_payload(payload: str) -> Literal["upi", "url", "text"]:
    low = payload.strip().lower()
    if low.startswith("upi://"):
        return "upi"
    if low.startswith(("http://", "https://")):
        return "url"
    if re.match(r"^[a-z0-9][a-z0-9\-.]*\.[a-z]{2,}(:\d+)?(/\S*)?$", low):
        return "url"
    return "text"


# --------------------------------------------------------------------------
# UPI parsing
# --------------------------------------------------------------------------
def parse_upi_uri(uri: str) -> UpiDetails:
    """Parse a upi:// URI into structured fields. Raises UpiParseError."""
    text = uri.strip()
    if not text.lower().startswith("upi://"):
        raise UpiParseError("Not a upi:// link.")
    try:
        parts = urlsplit(text)
        pairs = parse_qsl(parts.query, keep_blank_values=True, max_num_fields=50)
    except ValueError as exc:
        raise UpiParseError("The UPI link is malformed or has too many parameters.") from exc

    params: dict[str, str] = {}
    seen: dict[str, int] = {}
    for key, value in pairs:
        k = key.strip().lower()
        seen[k] = seen.get(k, 0) + 1
        params.setdefault(k, value.strip()[:300])
    duplicates = sorted(k for k, n in seen.items() if n > 1)

    amount_raw = params.get("am") or None
    amount: Optional[float] = None
    if amount_raw is not None:
        try:
            dec = Decimal(amount_raw)
            if dec.is_finite():
                amount = float(dec)
        except InvalidOperation:
            amount = None

    known = {"pa", "pn", "am", "tn", "cu", "mc", "tr", "url"}
    others = {k: v for k, v in list(params.items()) if k not in known}
    action = (parts.netloc or parts.path.strip("/")).lower()

    return UpiDetails(
        raw_uri=text[:MAX_PAYLOAD_CHARS],
        action=action or "unknown",
        payee_vpa=params.get("pa") or None,
        payee_name=params.get("pn") or None,
        amount_raw=amount_raw,
        amount=amount,
        transaction_note=params.get("tn") or None,
        currency=params.get("cu") or None,
        merchant_code=params.get("mc") or None,
        transaction_ref=params.get("tr") or None,
        url_param=params.get("url") or None,
        other_params=dict(list(others.items())[:20]),
        duplicate_params=duplicates,
    )


# --------------------------------------------------------------------------
# VPA analysis (RapidFuzz look-alike detection)
# --------------------------------------------------------------------------
def _find_lookalike(handle: str) -> Optional[tuple[str, float]]:
    """Return (real_handle, similarity%) if ``handle`` imitates a known one."""
    if handle in _KNOWN_SET:
        return None

    max_distance = 1 if len(handle) <= 5 else 2
    best: Optional[tuple[str, int]] = None
    for known in KNOWN_HANDLES:  # priority handles are first, so they win ties
        dist = Levenshtein.distance(handle, known)
        if dist <= max_distance and (best is None or dist < best[1]):
            best = (known, dist)

    if best is None:  # e.g. "ybl-support", "oksbi.in", "paytmbank"
        for known in PRIORITY_HANDLES:
            if handle.startswith(known) or handle.endswith(known):
                best = (known, abs(len(handle) - len(known)))
                break

    if best is None:
        return None
    return best[0], round(float(fuzz.ratio(handle, best[0])), 1)


def analyze_vpa(vpa: str) -> tuple[VpaAnalysis, list[RiskFlag]]:
    flags: list[RiskFlag] = []
    cleaned = vpa.strip()
    match = _VPA_RE.match(cleaned)
    if not match:
        flags.append(RiskFlag(
            code="INVALID_VPA",
            severity=Severity.MEDIUM,
            message=f"The payee UPI ID '{cleaned[:60]}' is not in a valid format (name@bank). "
                    "Genuine QR codes always carry a properly formed UPI ID.",
            points=20,
        ))
        return VpaAnalysis(vpa=cleaned[:120], valid_format=False), flags

    local = match.group("local")
    handle = match.group("handle").lower()
    analysis = VpaAnalysis(vpa=cleaned, local_part=local, handle=handle, valid_format=True)

    if handle in _KNOWN_SET:
        analysis.handle_recognised = True
        flags.append(RiskFlag(
            code="HANDLE_RECOGNISED",
            severity=Severity.INFO,
            message=f"The UPI handle '@{handle}' belongs to a recognised payment provider.",
            points=0,
        ))
        return analysis, flags

    lookalike = _find_lookalike(handle)
    if lookalike:
        real, similarity = lookalike
        analysis.lookalike_of = real
        analysis.similarity = similarity
        flags.append(RiskFlag(
            code="LOOKALIKE_HANDLE",
            severity=Severity.CRITICAL,
            message=f"'@{handle}' is not a real UPI handle but looks like '@{real}' "
                    f"({similarity:.0f}% similar). Scammers use near-identical handles to pass "
                    "for a trusted bank or app.",
            points=45,
        ))
    else:
        flags.append(RiskFlag(
            code="UNKNOWN_HANDLE",
            severity=Severity.LOW,
            message=f"'@{handle}' is not on our list of common UPI handles. It may be a smaller "
                    "bank, but double-check the payee name your UPI app shows.",
            points=10,
        ))
    return analysis, flags


# --------------------------------------------------------------------------
# Full UPI payload analysis
# --------------------------------------------------------------------------
def analyze_upi_payload(uri: str) -> UpiAnalysis:
    """Parse a upi:// payload and return details plus plain-English risk flags."""
    details = parse_upi_uri(uri)
    flags: list[RiskFlag] = []
    vpa_analysis: Optional[VpaAnalysis] = None

    # 1. Action type
    if details.action == "mandate":
        flags.append(RiskFlag(
            code="UNUSUAL_UPI_ACTION",
            severity=Severity.HIGH,
            message="This is a recurring-debit (mandate) request, not a one-time payment. "
                    "Approving it can let someone pull money from your account repeatedly.",
            points=30,
        ))
    elif details.action != "pay":
        flags.append(RiskFlag(
            code="UNUSUAL_UPI_ACTION",
            severity=Severity.MEDIUM,
            message=f"Unexpected UPI action '{details.action[:30]}'. A normal payment QR uses upi://pay.",
            points=15,
        ))

    # 2. Payee address
    if not details.payee_vpa:
        flags.append(RiskFlag(
            code="MISSING_PAYEE",
            severity=Severity.HIGH,
            message="The QR has no payee UPI ID, so you cannot tell who would get your money.",
            points=35,
        ))
    else:
        vpa_analysis, vpa_flags = analyze_vpa(details.payee_vpa)
        flags.extend(vpa_flags)

    # 3. Pre-filled amount
    has_amount = False
    if details.amount_raw is not None:
        if details.amount is None:
            flags.append(RiskFlag(
                code="INVALID_AMOUNT",
                severity=Severity.MEDIUM,
                message=f"The amount field ('{details.amount_raw[:20]}') is not a valid number.",
                points=15,
            ))
        elif details.amount <= 0:
            flags.append(RiskFlag(
                code="INVALID_AMOUNT",
                severity=Severity.MEDIUM,
                message="The QR carries a zero or negative amount, which is not valid for a payment.",
                points=15,
            ))
        else:
            has_amount = True
            flags.append(RiskFlag(
                code="PREFILLED_AMOUNT",
                severity=Severity.MEDIUM,
                message=f"This QR pre-fills {format_inr(details.amount)}. Scanning a QR code only ever "
                        "sends money - it can never receive it. Anyone asking you to scan to get a "
                        "refund, prize or cashback is trying to scam you.",
                points=12,
            ))
            if details.amount >= LARGE_AMOUNT_INR:
                flags.append(RiskFlag(
                    code="LARGE_AMOUNT",
                    severity=Severity.MEDIUM,
                    message=f"The pre-filled amount ({format_inr(details.amount)}) is large. "
                            "Check it carefully before approving.",
                    points=10,
                ))

    # 4. Currency
    if details.currency and details.currency.upper() != "INR":
        flags.append(RiskFlag(
            code="NON_INR_CURRENCY",
            severity=Severity.MEDIUM,
            message=f"The QR specifies currency '{details.currency[:10]}' instead of INR.",
            points=15,
        ))

    # 5. Bait keywords in payee name, note and UPI ID
    local_part = vpa_analysis.local_part if vpa_analysis else None
    bait = bait_flags({
        "payee name": details.payee_name,
        "payment note": details.transaction_note,
        "UPI ID": local_part,
    })
    flags.extend(bait)

    core_bait, _ = find_bait_terms(" ".join(filter(None, (
        details.payee_name, details.transaction_note, local_part,
    ))))
    if core_bait and has_amount:
        flags.append(RiskFlag(
            code="BAIT_WITH_AMOUNT",
            severity=Severity.CRITICAL,
            message="A 'refund/KYC/prize/cashback' story combined with a pre-filled payment is the "
                    "classic UPI collect scam: you scan expecting to receive money, but the app "
                    "debits you instead.",
            points=25,
        ))

    # 6. Payee name claims authority
    if details.payee_name:
        claim = _AUTHORITY_RE.search(details.payee_name)
        if claim:
            flags.append(RiskFlag(
                code="AUTHORITY_NAME_CLAIM",
                severity=Severity.MEDIUM,
                message=f"The payee name claims to be '{claim.group(0)}'. Banks, the RBI, NPCI and "
                        "government offices never ask you to pay a person's UPI ID to fix an account.",
                points=10,
            ))

    # 7. Extra link inside the UPI payload
    if details.url_param:
        flags.append(RiskFlag(
            code="URL_PARAM",
            severity=Severity.LOW,
            message="The UPI link carries an extra web link. Do not open it unless you trust the payee.",
            points=5,
        ))

    # 8. Duplicate parameters (apps may read the first or the last value)
    if details.duplicate_params:
        flags.append(RiskFlag(
            code="DUPLICATE_PARAMS",
            severity=Severity.MEDIUM,
            message="The QR repeats fields (" + ", ".join(details.duplicate_params) + "). Different UPI "
                    "apps may read different values, which is a known trick to show one payee and pay another.",
            points=15,
        ))

    return UpiAnalysis(details=details, vpa=vpa_analysis, flags=flags)
