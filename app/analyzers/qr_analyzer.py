"""qr_analyzer.py - turns decoded QR payloads (UPI links, web links, plain text) into risk + triage."""
from __future__ import annotations

from typing import Optional

from .. import forensics, qr_upi, triage
from ..common import bait_flags, build_risk
from ..schemas import QrPayloadResult, RiskAssessment, RiskFlag, Severity, Triage
from .url_analyzer import analyze_url

MAX_PAYLOADS_ANALYSED = 5


def analyse_payload(payload: str) -> QrPayloadResult:
    """Analyse one decoded QR payload (blocking; call from a worker thread)."""
    kind = qr_upi.classify_payload(payload)

    if kind == "upi":
        try:
            analysis = qr_upi.analyze_upi_payload(payload)
        except qr_upi.UpiParseError as exc:
            flags = [RiskFlag(code="MALFORMED_UPI", severity=Severity.MEDIUM,
                              message=f"This looks like a UPI link but cannot be read: {exc}", points=25)]
            risk = build_risk(flags)
            return QrPayloadResult(raw_payload=payload, payload_type="text", risk=risk, triage=triage.triage_text(risk))
        risk = build_risk(analysis.flags)
        return QrPayloadResult(
            raw_payload=payload, payload_type="upi", upi=analysis.details, vpa=analysis.vpa, risk=risk,
            triage=triage.triage_upi(analysis.details, analysis.vpa, risk),
        )

    if kind == "url":
        try:
            scan = analyze_url(payload)
        except forensics.InvalidURLError as exc:
            flags = [RiskFlag(code="MALFORMED_URL", severity=Severity.MEDIUM,
                              message=f"The QR contains a web link that cannot be checked: {exc}", points=20)]
            risk = build_risk(flags)
            return QrPayloadResult(raw_payload=payload, payload_type="text", risk=risk, triage=triage.triage_text(risk))
        return QrPayloadResult(raw_payload=payload, payload_type="url", url_scan=scan, risk=scan.risk, triage=scan.triage)

    flags = [RiskFlag(code="NOT_PAYMENT_OR_LINK", severity=Severity.INFO,
                      message="This QR holds plain text, not a payment request or web link.", points=0)]
    flags.extend(bait_flags({"QR text": payload}))
    risk = build_risk(flags)
    return QrPayloadResult(raw_payload=payload[:500], payload_type="text", risk=risk, triage=triage.triage_text(risk))


def process_qr(image_bytes: bytes) -> list[QrPayloadResult]:
    """Decode every QR in an image (raises qr_upi.QRDecodeError) and analyse up to MAX_PAYLOADS_ANALYSED of them."""
    payloads = qr_upi.decode_qr_image(image_bytes)[:MAX_PAYLOADS_ANALYSED]
    return [analyse_payload(p) for p in payloads]


def overall_risk(results: list[QrPayloadResult]) -> RiskAssessment:
    worst = max(results, key=lambda r: r.risk.risk_score)
    if len(results) == 1:
        return worst.risk
    flags = list(worst.risk.flags)
    flags.append(RiskFlag(
        code="MULTIPLE_QR_CODES",
        severity=Severity.MEDIUM,
        message=f"This image contains {len(results)} separate QR codes. Scammers sometimes paste their own "
                "code over a genuine one - make sure the code you meant to scan is the one being read.",
        points=10,
    ))
    return build_risk(flags)


def overall_triage(results: list[QrPayloadResult]) -> Optional[Triage]:
    worst = max(results, key=lambda r: r.risk.risk_score)
    if worst.triage is None:
        return None
    return triage.add_multi_qr_notes(worst.triage, len(results))
