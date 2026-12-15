"""Shared helpers: bait-keyword detection, INR formatting and risk scoring."""
from __future__ import annotations

import re
from typing import Mapping, Optional

from .schemas import RiskAssessment, RiskFlag, RiskLevel, Severity

# --------------------------------------------------------------------------
# Bait keywords
# --------------------------------------------------------------------------
CORE_BAIT_KEYWORDS: tuple[str, ...] = ("refund", "kyc", "prize", "cashback")
EXTENDED_BAIT_KEYWORDS: tuple[str, ...] = (
    "lottery", "reward", "winner", "lucky", "giveaway", "bonus", "otp",
)

# Undo common "leetspeak" disguises: r3fund, k y c, pr1ze ...
_LEET = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s"})


def _compile(keyword: str) -> re.Pattern[str]:
    """Match the keyword even with 1-2 separator chars between letters (k.y.c, re-fund).

    Short keywords (<=3 letters) must stand alone so 'sky c...' does not trigger 'kyc'.
    """
    sep = r"[\W_]{0,2}"
    body = sep.join(re.escape(ch) for ch in keyword)
    if len(keyword) <= 3:
        return re.compile(rf"(?<![a-z]){body}(?![a-z])")
    return re.compile(body)


_CORE_PATTERNS = {kw: _compile(kw) for kw in CORE_BAIT_KEYWORDS}
_EXT_PATTERNS = {kw: _compile(kw) for kw in EXTENDED_BAIT_KEYWORDS}


def find_bait_terms(text: Optional[str]) -> tuple[list[str], list[str]]:
    """Return (core_hits, extended_hits) found in ``text``."""
    if not text:
        return [], []
    low = text.lower()
    variants = (low, low.translate(_LEET))
    core = [kw for kw, pat in _CORE_PATTERNS.items() if any(pat.search(v) for v in variants)]
    ext = [kw for kw, pat in _EXT_PATTERNS.items() if any(pat.search(v) for v in variants)]
    return core, ext


def bait_flags(fields: Mapping[str, Optional[str]]) -> list[RiskFlag]:
    """Scan labelled text fields and return bait-keyword flags.

    ``fields`` maps a human label ("payment note", "link") to its text.
    """
    core_terms: list[str] = []
    ext_terms: list[str] = []
    core_where: list[str] = []
    ext_where: list[str] = []
    for label, text in fields.items():
        core, ext = find_bait_terms(text)
        for t in core:
            if t not in core_terms:
                core_terms.append(t)
        for t in ext:
            if t not in ext_terms:
                ext_terms.append(t)
        if core:
            core_where.append(label)
        if ext:
            ext_where.append(label)

    flags: list[RiskFlag] = []
    if core_terms:
        points = min(36, 20 + 8 * (len(core_terms) - 1))
        flags.append(RiskFlag(
            code="BAIT_KEYWORD",
            severity=Severity.HIGH,
            message=(
                f"Uses bait words scammers love ({', '.join(repr(t) for t in core_terms)}) "
                f"in the {' and '.join(core_where)}. Real refunds, cashback and KYC updates "
                "never need you to pay or scan anything."
            ),
            points=points,
        ))
    if ext_terms:
        flags.append(RiskFlag(
            code="BAIT_KEYWORD_WEAK",
            severity=Severity.LOW,
            message=(
                f"Contains words often used as lures ({', '.join(repr(t) for t in ext_terms)}) "
                f"in the {' and '.join(ext_where)}."
            ),
            points=8,
        ))
    return flags


# --------------------------------------------------------------------------
# Formatting
# --------------------------------------------------------------------------
def format_inr(value: float) -> str:
    """Format a number the Indian way: 1234567.5 -> ₹12,34,567.50."""
    sign = "-" if value < 0 else ""
    whole, frac = f"{abs(value):.2f}".split(".")
    if len(whole) > 3:
        head, tail = whole[:-3], whole[-3:]
        head = re.sub(r"(\d)(?=(\d\d)+$)", r"\1,", head)
        whole = f"{head},{tail}"
    return f"{sign}₹{whole}.{frac}"


# --------------------------------------------------------------------------
# Scoring
# --------------------------------------------------------------------------
_SEVERITY_RANK = {
    Severity.CRITICAL: 4,
    Severity.HIGH: 3,
    Severity.MEDIUM: 2,
    Severity.LOW: 1,
    Severity.INFO: 0,
}

_VERDICTS = {
    RiskLevel.LOW: (
        "No major red flags in our static checks. That is not a guarantee - only pay people "
        "you know, and check the name shown on your UPI app before you confirm."
    ),
    RiskLevel.MEDIUM: (
        "Some warning signs. Do not pay or log in until you have confirmed who is behind this "
        "using a phone number or website you already trust."
    ),
    RiskLevel.HIGH: (
        "Likely a scam. Do not pay, scan further or enter any details. If you have already "
        "shared details or paid, call 1930 (National Cyber Crime Helpline) or report at "
        "cybercrime.gov.in right away."
    ),
    RiskLevel.CRITICAL: (
        "Almost certainly a scam. Stop now - do not pay or enter any details. If you have "
        "already shared details or paid, call 1930 (National Cyber Crime Helpline) or report "
        "at cybercrime.gov.in immediately and inform your bank."
    ),
}


def _level_for(score: int) -> RiskLevel:
    if score >= 70:
        return RiskLevel.CRITICAL
    if score >= 45:
        return RiskLevel.HIGH
    if score >= 20:
        return RiskLevel.MEDIUM
    return RiskLevel.LOW


def build_risk(flags: list[RiskFlag]) -> RiskAssessment:
    """Turn a list of flags into a 0-100 score, level and verdict.

    * Flags are de-duplicated by ``code`` (highest points win).
    * Points add up, capped at 100.
    * Any CRITICAL flag floors the score at 75.
    """
    unique: dict[str, RiskFlag] = {}
    for f in flags:
        current = unique.get(f.code)
        if current is None or f.points > current.points:
            unique[f.code] = f

    ordered = sorted(unique.values(), key=lambda f: (-_SEVERITY_RANK[f.severity], -f.points, f.code))
    if not ordered:
        ordered = [RiskFlag(
            code="NO_RED_FLAGS",
            severity=Severity.INFO,
            message="None of the static checks found anything suspicious.",
            points=0,
        )]

    score = min(100, sum(f.points for f in ordered))
    if any(f.severity == Severity.CRITICAL for f in ordered):
        score = max(score, 75)

    level = _level_for(score)
    return RiskAssessment(risk_score=score, risk_level=level, verdict=_VERDICTS[level], flags=ordered)
