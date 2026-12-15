"""Offline tests for SafeLink Phase 1 (no network access required)."""
import cv2
import numpy as np
import pytest
from fastapi.testclient import TestClient

from app import forensics, qr_upi
from app.common import build_risk, find_bait_terms, format_inr
from app.main import app

client = TestClient(app)


def codes(analysis):
    return {f.code for f in analysis.flags}


# ---- UPI parsing & flags -------------------------------------------------
def test_scam_upi_is_critical():
    uri = "upi://pay?pa=refund.desk@oksbl&pn=SBI%20Refund%20Dept&am=4999&tn=KYC%20cashback"
    analysis = qr_upi.analyze_upi_payload(uri)
    assert analysis.details.payee_vpa == "refund.desk@oksbl"
    assert analysis.details.amount == 4999.0
    assert {"LOOKALIKE_HANDLE", "PREFILLED_AMOUNT", "BAIT_KEYWORD", "BAIT_WITH_AMOUNT"} <= codes(analysis)
    assert analysis.vpa.lookalike_of == "oksbi"
    risk = build_risk(analysis.flags)
    assert risk.risk_level.value == "critical" and risk.risk_score >= 75


def test_clean_upi_is_low_risk():
    analysis = qr_upi.analyze_upi_payload("upi://pay?pa=ravi@okicici&pn=Ravi%20Kumar")
    risk = build_risk(analysis.flags)
    assert risk.risk_level.value == "low"
    assert "HANDLE_RECOGNISED" in codes(analysis)


@pytest.mark.parametrize("handle,real", [("ybi", "ybl"), ("paytn", "paytm"), ("okicic1", "okicici"), ("axl.support", "axl")])
def test_lookalike_handles(handle, real):
    analysis, flags = qr_upi.analyze_vpa(f"someone@{handle}")
    assert analysis.lookalike_of == real
    assert any(f.code == "LOOKALIKE_HANDLE" for f in flags)


def test_duplicate_and_invalid():
    analysis = qr_upi.analyze_upi_payload("upi://pay?pa=a@ybl&pa=b@ybl&am=abc")
    assert {"DUPLICATE_PARAMS", "INVALID_AMOUNT"} <= codes(analysis)


def test_mandate_flagged():
    analysis = qr_upi.analyze_upi_payload("upi://mandate?pa=shop@ybl&am=100")
    assert "UNUSUAL_UPI_ACTION" in codes(analysis)


# ---- helpers -------------------------------------------------------------
def test_bait_detection():
    assert find_bait_terms("Get your r3fund now")[0] == ["refund"]
    assert find_bait_terms("k.y.c update")[0] == ["kyc"]
    assert find_bait_terms("Sky cinema tickets")[0] == []


def test_format_inr():
    assert format_inr(1234567.5) == "₹12,34,567.50"
    assert format_inr(999) == "₹999.00"


# ---- URL forensics (no network) -----------------------------------------
def test_normalize_url():
    n = forensics.normalize_url("Example.COM/path#frag")
    assert n.url == "https://example.com/path" and n.scheme == "https"
    for bad in ["javascript:alert(1)", "http://localhost", "http://exa mple.com", ""]:
        with pytest.raises(forensics.InvalidURLError):
            forensics.normalize_url(bad)


def test_ssrf_guard():
    for ip in ["127.0.0.1", "10.0.0.5", "169.254.169.254", "192.168.1.1", "::1", "::ffff:127.0.0.1"]:
        assert not forensics._is_public_ip(ip)
    assert forensics._is_public_ip("8.8.8.8")
    with pytest.raises(forensics.UnsafeTargetError):
        forensics.assert_public_host("127.0.0.1", 80)


def test_url_endpoint_static_only():
    r = client.post("/api/scan/url", json={
        "url": "http://paytm-kyc-update.xyz/login?refund=1",
        "expand": False, "check_whois": False, "check_ssl": False,
    })
    assert r.status_code == 200
    body = r.json()
    found = {f["code"] for f in body["risk"]["flags"]}
    assert {"NO_HTTPS", "SUSPICIOUS_TLD", "BRAND_IMPERSONATION", "BAIT_KEYWORD"} <= found
    assert body["risk"]["risk_level"] in ("high", "critical")


def test_url_endpoint_rejects_bad_input():
    assert client.post("/api/scan/url", json={"url": "javascript:alert(1)"}).status_code == 422


# ---- QR endpoint ---------------------------------------------------------
def test_qr_endpoint_rejects_non_image():
    r = client.post("/api/scan/qr", files={"file": ("x.png", b"not an image", "image/png")})
    assert r.status_code == 422


def test_qr_endpoint_empty_file():
    r = client.post("/api/scan/qr", files={"file": ("x.png", b"", "image/png")})
    assert r.status_code == 400


def test_qr_endpoint_blank_image_has_no_code():
    ok, buf = cv2.imencode(".png", np.full((200, 200, 3), 255, dtype=np.uint8))
    assert ok
    r = client.post("/api/scan/qr", files={"file": ("blank.png", buf.tobytes(), "image/png")})
    assert r.status_code == 422


def test_qr_roundtrip_if_encoder_available():
    if not hasattr(cv2, "QRCodeEncoder"):
        pytest.skip("this OpenCV build has no QRCodeEncoder")
    uri = "upi://pay?pa=refund@oksbl&pn=Refund&am=2000&tn=cashback"
    qr = cv2.QRCodeEncoder.create().encode(uri)
    qr = cv2.resize(qr, None, fx=6, fy=6, interpolation=cv2.INTER_NEAREST)
    qr = cv2.copyMakeBorder(qr, 40, 40, 40, 40, cv2.BORDER_CONSTANT, value=255)
    ok, buf = cv2.imencode(".png", qr)
    assert ok
    r = client.post("/api/scan/qr", files={"file": ("qr.png", buf.tobytes(), "image/png")})
    assert r.status_code == 200
    body = r.json()
    assert body["results"][0]["payload_type"] == "upi"
    assert body["overall_risk"]["risk_level"] == "critical"
