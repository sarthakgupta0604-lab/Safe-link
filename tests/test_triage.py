"""Phase 3 triage tests: rule engine, evasion scenarios, QR/UPI, API wiring, optional-AI fallback.

Unit tests need no network and no FastAPI. Tests named test_api_* use the FastAPI client fixture (conftest.py).
"""
import re
import time

import pytest

from app import forensics, qr_upi, triage
from app.common import build_risk
from app.triage import (
    BRAND_SPOOF, CREDENTIAL, INSECURE, INTERNAL, LOOKALIKE, MALWARE, REDIRECT, SAFE, SUSPICIOUS, UPI_TRAP,
)

JARGON = ("ssrf", "punycode", "homoglyph", "whois", "idna", "tld", "dns", "regex", "heuristic")
STATIC = {"expand": False, "check_whois": False, "check_ssl": False}


def scan(url, **kw):
    return forensics.scan_url(url, **{**STATIC, **kw})


def tri(url, **kw):
    return triage.triage_url(scan(url, **kw))


def upi(uri):
    a = qr_upi.analyze_upi_payload(uri)
    risk = build_risk(a.flags)
    return risk, triage.triage_upi(a.details, a.vpa, risk)


def sentences(text):
    return len(re.findall(r"[.!?](?:\s|$)", text))


def has_reporting(t):
    blob = " ".join(t.recommended_actions)
    return "1930" in blob and "cybercrime.gov.in" in blob


def assert_well_formed(t):
    assert t.scam_category in triage.CATEGORIES
    assert 1 <= sentences(t.plain_summary) <= 2, t.plain_summary
    assert not any(j in t.plain_summary.lower() for j in JARGON), t.plain_summary
    assert 1 <= len(t.potential_risks) <= triage.MAX_ITEMS and 1 <= len(t.recommended_actions) <= triage.MAX_ITEMS
    assert all(isinstance(x, str) and x for x in t.potential_risks + t.recommended_actions)
    assert t.source == "rules"


@pytest.fixture(autouse=True)
def _no_ai_env(monkeypatch):
    for name in ("SAFELINK_AI_TRIAGE", "SAFELINK_AI_TRIAGE_TIMEOUT", "SAFELINK_AI_ENDPOINT", "SAFELINK_AI_API_KEY"):
        monkeypatch.delenv(name, raising=False)

    def forbidden(payload, timeout):
        raise AssertionError("AI must not be called unless a test enables it")
    monkeypatch.setattr(triage, "_call_ai", forbidden)


# ---- benign ---------------------------------------------------------------
@pytest.mark.parametrize("url", ["https://example.com/", "https://www.python.org/downloads/", "https://accounts.google.com/signin/v2/identifier",
                                 "https://www.sbi.co.in/", "https://www.pinterest.com/pin/12345/", "https://example.com/account/reset-password"])
def test_benign_urls_are_safe_with_clear_guidance(url):
    t = tri(url)
    assert_well_formed(t)
    assert t.scam_category == SAFE and t.risk_level.value == "low"
    assert "no major warning signs" in t.plain_summary
    assert any("UPI PIN" in a for a in t.recommended_actions)
    assert not has_reporting(t)                                    # no alarm for a clean link
    assert len(t.potential_risks) == 1 and "no automated check" in t.potential_risks[0]


def test_benign_upi_qr_is_safe_and_names_the_payee():
    risk, t = upi("upi://pay?pa=ravi@okicici&pn=Ravi%20Kumar")
    assert_well_formed(t)
    assert t.scam_category == SAFE and "Ravi Kumar" in t.plain_summary


def test_shop_qr_with_amount_and_known_handle_is_not_called_a_trap():
    risk, t = upi("upi://pay?pa=shop@okicici&pn=Corner%20Store&am=250")
    assert t.scam_category == SAFE and "₹250.00" in t.plain_summary


# ---- evasion scenarios ---------------------------------------------------------
def test_subdomain_spoof_is_explained():
    t = tri("https://accounts.google.com.security-session-check.example.com/signin/v2/identifier")
    assert_well_formed(t)
    assert t.scam_category == BRAND_SPOOF and t.risk_level.value == "critical"
    assert "example.com" in t.plain_summary and "trusted brand" in t.plain_summary
    assert any("fake copy of a trusted site" in r for r in t.potential_risks)
    assert has_reporting(t) and any("official website address yourself" in a for a in t.recommended_actions)


def test_punycode_homograph_is_explained_in_human_terms():
    t = tri("https://xn--80ak6aa92e.example.com/")
    assert_well_formed(t)
    assert t.scam_category == LOOKALIKE and t.risk_level.value == "critical"
    assert "look-alike characters" in t.plain_summary and "аррӏе" in t.plain_summary
    assert any("account takeover" in r for r in t.potential_risks) and has_reporting(t)


def test_percent_encoded_brand_link_is_caught():
    t = tri("http://%70%61%79%74%6d-%6b%79%63.example.com/x")
    assert_well_formed(t)
    assert t.scam_category == BRAND_SPOOF and has_reporting(t)
    assert any("unencrypted HTTP" in r for r in t.potential_risks) or any("hidden" in r.lower() for r in t.potential_risks)


def test_encoded_only_link_is_called_obfuscated():
    t = tri("https://example.com/%70%61%79/%72%65%66%75%6e%64/%6b%79%63")
    assert t.scam_category == LOOKALIKE and "hidden codes" in t.plain_summary


def test_upi_pin_path_warns_about_pin_theft():
    t = tri("https://example.com/help/privacy-policy/terms/support/official-verified-portal/update-upi-pin")
    assert_well_formed(t)
    assert t.scam_category == CREDENTIAL and t.risk_level.value in ("high", "critical")
    assert "UPI PIN" in t.plain_summary
    assert any("UPI PIN" in r and "debit your account" in r for r in t.potential_risks)
    assert any("Never type your UPI PIN" in a for a in t.recommended_actions) and has_reporting(t)


def test_raw_ip_http_phishing_has_reporting_guidance():
    t = tri("http://93.184.216.34/login")
    assert_well_formed(t)
    assert t.scam_category == CREDENTIAL
    assert any("bare IP" in r for r in t.potential_risks) and any("unencrypted HTTP" in r for r in t.potential_risks)
    assert has_reporting(t)


def test_plain_http_site_is_called_insecure_not_scam():
    t = tri("http://example.com/")
    assert_well_formed(t)
    assert t.scam_category == INSECURE and t.risk_level.value == "low"
    assert any("unencrypted HTTP" in r for r in t.potential_risks)
    assert any("HTTPS" in a for a in t.recommended_actions)


def test_brand_domain_phish_with_bait_words():
    t = tri("http://paytm-kyc-update.xyz/login?refund=1")
    assert_well_formed(t)
    assert t.scam_category == BRAND_SPOOF and t.risk_level.value == "critical" and has_reporting(t)
    assert any("refund" in r.lower() or "KYC" in r for r in t.potential_risks)


def test_unresolved_shortener_is_a_redirect_category():
    t = tri("https://bit.ly/abc123")
    assert_well_formed(t)
    assert t.scam_category == REDIRECT and "shortened link" in t.plain_summary


def test_apk_link_is_malware_risk_and_at_least_high():
    t = tri("https://example.com/kyc/update.apk")
    assert_well_formed(t)
    assert t.scam_category == MALWARE and t.risk_level.value in ("high", "critical")
    assert any("SMS and OTPs" in r for r in t.potential_risks) and has_reporting(t)
    assert any("Play Store" in a for a in t.recommended_actions)


# ---- internal / SSRF -------------------------------------------------------------
@pytest.mark.parametrize("url", ["http://127.0.0.1/", "http://10.0.0.1/", "http://169.254.169.254/latest/meta-data/",
                                 "http://192.168.1.1/", "http://[::1]/", "http://%31%32%37.0.0.1/"])
def test_internal_targets_are_restricted_high_with_reporting(url):
    s = scan(url)
    t = triage.triage_url(s)
    assert_well_formed(t)
    assert t.scam_category == INTERNAL
    assert t.risk_level.value in ("high", "critical")            # floor applied even when the scan scored lower
    assert "did not open it" in t.plain_summary
    assert any("private services" in r for r in t.potential_risks) and has_reporting(t)
    assert triage.ai_enabled() is False


def test_internal_floor_never_changes_the_scan_score():
    s = scan("http://127.0.0.1/")
    before = (s.risk.risk_score, s.risk.risk_level, [f.code for f in s.risk.flags])
    t = triage.triage_url(s)
    assert (s.risk.risk_score, s.risk.risk_level, [f.code for f in s.risk.flags]) == before
    assert t.risk_level.value == "high" and s.risk.risk_level.value != "high"


def test_blocked_redirect_hop_is_internal_category(monkeypatch):
    import httpx
    real = httpx.Client
    monkeypatch.setattr(forensics, "assert_public_host", lambda h, p: ["93.184.216.34"] if h.endswith(".test") else (_ for _ in ()).throw(
        forensics.UnsafeTargetError("internal")))
    monkeypatch.setattr(forensics.httpx, "Client", lambda **kw: real(transport=httpx.MockTransport(
        lambda req: httpx.Response(302, headers={"location": "http://169.254.169.254/"})), **kw))
    s = forensics.scan_url("https://short.test/x", check_whois=False, check_ssl=False)
    assert triage.triage_url(s).scam_category == INTERNAL


# ---- UPI / QR payloads --------------------------------------------------------------
def test_risky_upi_collect_trap_explains_pin_and_money_loss():
    risk, t = upi("upi://pay?pa=refund.desk@oksbl&pn=SBI%20Refund%20Dept&am=4999&tn=KYC%20cashback")
    assert_well_formed(t)
    assert t.scam_category == UPI_TRAP and t.risk_level.value == "critical"
    assert "₹4,999.00" in t.plain_summary and "never receives it" in t.plain_summary and "@oksbi" in t.plain_summary
    assert any("UPI PIN" in r and "taken OUT of your account" in r for r in t.potential_risks)
    assert any("stranger's account" in r for r in t.potential_risks)
    assert any("RECEIVE money" in a for a in t.recommended_actions) and has_reporting(t)


def test_mandate_request_explains_repeat_debits():
    risk, t = upi("upi://mandate?pa=shop@ybl&am=100")
    assert t.scam_category == UPI_TRAP and "repeat-debit" in t.plain_summary
    assert any("repeatedly" in r for r in t.potential_risks)


def test_missing_payee_and_duplicate_params():
    _, t1 = upi("upi://pay?am=500")
    assert t1.scam_category == UPI_TRAP and any("cannot tell who" in r for r in t1.potential_risks)
    _, t2 = upi("upi://pay?pa=a@ybl&pa=b@ybl&am=10")
    assert any("another" in r for r in t2.potential_risks)


def test_triage_text_for_plain_qr():
    risk = build_risk([])
    t = triage.triage_text(risk)
    assert t.scam_category == SAFE and "plain text" in t.plain_summary


def test_multiple_qr_codes_add_sticker_warning():
    _, t = upi("upi://pay?pa=ravi@okicici&pn=Ravi")
    t2 = triage.add_multi_qr_notes(t, 2)
    assert "sticker" in t2.potential_risks[0] and t2.scam_category == t.scam_category
    assert triage.add_multi_qr_notes(t, 1) is t


def test_level_specific_actions():
    low = tri("https://example.com/")
    med = tri("http://93.184.216.34/login")
    crit = tri("https://xn--80ak6aa92e.example.com/")
    assert not has_reporting(low)
    assert any("1930" in a for a in med.recommended_actions)
    assert crit.recommended_actions[-1] == triage.REPORT_LINE


def test_triage_is_deterministic():
    a, b = tri("https://xn--80ak6aa92e.example.com/"), tri("https://xn--80ak6aa92e.example.com/")
    assert a == b


# ---- optional AI refinement: disabled / success / every failure falls back -------------
HIGH_URL = "https://accounts.google.com.security-session-check.example.com/signin"
GOOD_AI = {"plain_summary": "This site is pretending to be a famous brand to steal your login.",
           "potential_risks": ["Your password could be stolen."], "recommended_actions": ["Do not log in."]}


def enable_ai(monkeypatch, fn, timeout=None):
    monkeypatch.setenv("SAFELINK_AI_TRIAGE", "true")
    if timeout is not None:
        monkeypatch.setenv("SAFELINK_AI_TRIAGE_TIMEOUT", str(timeout))
    monkeypatch.setattr(triage, "_call_ai", fn)


def test_ai_is_off_by_default_and_never_called():
    assert triage.ai_enabled() is False
    assert tri(HIGH_URL).source == "rules"     # _call_ai raises AssertionError if reached (autouse fixture)


@pytest.mark.parametrize("value", ["false", "0", "", "no", "off", "maybe"])
def test_ai_toggle_values_that_mean_off(monkeypatch, value):
    monkeypatch.setenv("SAFELINK_AI_TRIAGE", value)
    assert triage.ai_enabled() is False
    assert tri(HIGH_URL).source == "rules"


def test_ai_success_rewrites_text_but_never_category_level_or_score(monkeypatch):
    base = tri(HIGH_URL)
    enable_ai(monkeypatch, lambda payload, timeout: GOOD_AI)
    s = scan(HIGH_URL)
    t = triage.triage_url(s)
    assert t.source == "ai" and t.plain_summary == GOOD_AI["plain_summary"]
    assert t.scam_category == base.scam_category and t.risk_level == base.risk_level
    assert has_reporting(t), "reporting guidance must survive an AI rewrite for high/critical results"
    assert s.risk.risk_score == scan(HIGH_URL).risk.risk_score


def test_ai_payload_is_minimal_and_has_no_secrets(monkeypatch):
    seen = {}
    def spy(payload, timeout):
        seen.update(payload)
        return GOOD_AI
    enable_ai(monkeypatch, spy)
    monkeypatch.setenv("SAFELINK_AI_API_KEY", "super-secret-key-value-123")
    tri(HIGH_URL + "?token=PRIVATE")
    blob = str(seen)
    assert "PRIVATE" not in blob and "super-secret" not in blob and "http" not in seen["host"]
    assert set(seen) == {"category", "risk_level", "risk_score", "host", "flags", "draft"}


@pytest.mark.parametrize("exc", [RuntimeError("boom"), TimeoutError("slow"), ValueError("bad"), OSError("net down"),
                                 triage.AIUnavailable("not configured")])
def test_ai_errors_fall_back_to_rules(monkeypatch, exc):
    def boom(payload, timeout):
        raise exc
    enable_ai(monkeypatch, boom)
    t = tri(HIGH_URL)
    assert t.source == "rules" and t == _rules_only(HIGH_URL)


def _rules_only(url):
    import os
    old = os.environ.pop("SAFELINK_AI_TRIAGE", None)
    try:
        return tri(url)
    finally:
        if old is not None:
            os.environ["SAFELINK_AI_TRIAGE"] = old


def test_ai_timeout_returns_quickly_with_rules(monkeypatch):
    def slow(payload, timeout):
        time.sleep(2.0)
        return GOOD_AI
    enable_ai(monkeypatch, slow, timeout=0.2)
    started = time.time()
    t = tri(HIGH_URL)
    assert time.time() - started < 1.2 and t.source == "rules"


@pytest.mark.parametrize("bad", [
    None, [], "text", {}, {"plain_summary": "ok"},
    {**GOOD_AI, "potential_risks": "not a list"}, {**GOOD_AI, "recommended_actions": []},
    {**GOOD_AI, "plain_summary": 42}, {**GOOD_AI, "plain_summary": "Visit http://evil.example/ now"},
    {**GOOD_AI, "recommended_actions": ["Click www.evil.example"]}, {**GOOD_AI, "potential_risks": ["<script>x</script>"]},
    {**GOOD_AI, "plain_summary": "   "},
])
def test_malformed_ai_answers_fall_back(monkeypatch, bad):
    enable_ai(monkeypatch, lambda payload, timeout: bad)
    assert tri(HIGH_URL).source == "rules"


def test_ai_output_is_sanitised_and_capped(monkeypatch):
    messy = {"plain_summary": "Line one\x00\x07 with  odd\x1b spacing " + "x" * 800,
             "potential_risks": [f"risk {i}" for i in range(20)], "recommended_actions": ["step " + "y" * 500] * 20}
    enable_ai(monkeypatch, lambda p, t: messy)
    t = tri(HIGH_URL)
    assert t.source == "ai" and len(t.plain_summary) <= 400 and "\x00" not in t.plain_summary
    assert len(t.potential_risks) <= triage.MAX_ITEMS and len(t.recommended_actions) <= triage.MAX_ITEMS
    assert all(len(a) <= 240 for a in t.recommended_actions) and has_reporting(t)


def test_ai_is_skipped_for_internal_targets_and_clean_results(monkeypatch):
    calls = []
    enable_ai(monkeypatch, lambda p, t: calls.append(1) or GOOD_AI)
    assert tri("http://127.0.0.1/").source == "rules"
    assert tri("http://169.254.169.254/latest/").source == "rules"
    assert tri("https://example.com/").source == "rules"
    assert calls == []


def test_unconfigured_real_ai_call_falls_back(monkeypatch):
    monkeypatch.undo()                                   # use the real _call_ai with the toggle on but no endpoint
    monkeypatch.setenv("SAFELINK_AI_TRIAGE", "true")
    assert tri(HIGH_URL).source == "rules"
    monkeypatch.setenv("SAFELINK_AI_ENDPOINT", "http://insecure.example/")   # http is refused
    assert tri(HIGH_URL).source == "rules"


def test_ai_timeout_setting_is_clamped(monkeypatch):
    monkeypatch.setenv("SAFELINK_AI_TRIAGE_TIMEOUT", "9999")
    assert triage.ai_timeout() == 10.0
    monkeypatch.setenv("SAFELINK_AI_TRIAGE_TIMEOUT", "0")
    assert triage.ai_timeout() == 0.2
    monkeypatch.setenv("SAFELINK_AI_TRIAGE_TIMEOUT", "nonsense")
    assert triage.ai_timeout() == 4.0


# ---- API wiring (FastAPI) ---------------------------------------------------------------------------
LEGACY_URL_KEYS = {"input_url", "normalized_url", "final_url", "was_expanded", "redirect_chain", "domain", "ssl", "risk", "scanned_at"}
TRIAGE_KEYS = {"scam_category", "risk_level", "plain_summary", "potential_risks", "recommended_actions", "source"}


def post_url(client, url, **kw):
    return client.post("/api/scan/url", json={"url": url, **STATIC, **kw})


def test_api_url_response_has_triage_and_keeps_legacy_fields(client):
    r = post_url(client, "https://example.com/")
    body = r.json()
    assert r.status_code == 200 and LEGACY_URL_KEYS <= set(body)
    assert set(body["triage"]) == TRIAGE_KEYS and body["triage"]["scam_category"] == SAFE


def test_api_risk_is_identical_with_and_without_triage(client):
    body = post_url(client, HIGH_URL).json()
    direct = scan(HIGH_URL)
    assert body["risk"]["risk_score"] == direct.risk.risk_score
    assert [f["code"] for f in body["risk"]["flags"]] == [f.code for f in direct.risk.flags]


@pytest.mark.parametrize("url,category", [
    (HIGH_URL, BRAND_SPOOF), ("https://xn--80ak6aa92e.example.com/", LOOKALIKE),
    ("https://example.com/help/support/official-portal/update-upi-pin", CREDENTIAL), ("http://example.com/", INSECURE),
])
def test_api_triage_categories(client, url, category):
    assert post_url(client, url).json()["triage"]["scam_category"] == category


@pytest.mark.parametrize("url", ["http://127.0.0.1/", "http://10.0.0.1/", "http://169.254.169.254/latest/meta-data/", "http://[::1]/"])
def test_api_blocked_internal_targets_are_fast_and_never_wait_on_ai(client, monkeypatch, url):
    def boom(payload, timeout):
        raise AssertionError("AI must not run for internal targets")
    monkeypatch.setenv("SAFELINK_AI_TRIAGE", "true")
    monkeypatch.setattr(triage, "_call_ai", boom)
    started = time.time()
    r = post_url(client, url, expand=True)
    body = r.json()
    assert r.status_code == 200 and time.time() - started < 2.0
    assert body["triage"]["scam_category"] == INTERNAL and body["triage"]["source"] == "rules"
    assert any("1930" in a for a in body["triage"]["recommended_actions"])
    assert "INTERNAL_ADDRESS" in {f["code"] for f in body["risk"]["flags"]}


def test_api_triage_survives_ai_failure(client, monkeypatch):
    monkeypatch.setenv("SAFELINK_AI_TRIAGE", "true")
    monkeypatch.setattr(triage, "_call_ai", lambda p, t: (_ for _ in ()).throw(RuntimeError("down")))
    r = post_url(client, HIGH_URL)
    assert r.status_code == 200 and r.json()["triage"]["source"] == "rules"


def test_api_qr_payload_triage_without_image_decoding(monkeypatch):
    pytest.importorskip("fastapi")
    from app import main as app_main
    scam = app_main._analyse_payload("upi://pay?pa=refund.desk@oksbl&pn=SBI%20Refund&am=4999&tn=KYC%20cashback")
    ok = app_main._analyse_payload("upi://pay?pa=ravi@okicici&pn=Ravi")
    text = app_main._analyse_payload("hello there")
    assert scam.triage.scam_category == UPI_TRAP and ok.triage.scam_category == SAFE and text.triage.scam_category == SAFE
    overall = app_main._overall_triage([ok, scam])
    assert overall.scam_category == UPI_TRAP and "sticker" in overall.potential_risks[0]
    assert app_main._overall_triage([ok]).scam_category == SAFE


def test_api_qr_image_end_to_end(client):
    cv2 = pytest.importorskip("cv2")
    if not hasattr(cv2, "QRCodeEncoder"):
        pytest.skip("this OpenCV build cannot encode QR codes")
    uri = "upi://pay?pa=refund@oksbl&pn=Refund&am=2000&tn=cashback"
    qr = cv2.QRCodeEncoder.create().encode(uri)
    qr = cv2.copyMakeBorder(cv2.resize(qr, None, fx=6, fy=6, interpolation=cv2.INTER_NEAREST), 40, 40, 40, 40, cv2.BORDER_CONSTANT, value=255)
    ok, buf = cv2.imencode(".png", qr)
    r = client.post("/api/scan/qr", files={"file": ("qr.png", buf.tobytes(), "image/png")})
    body = r.json()
    assert r.status_code == 200 and {"qr_count", "results", "overall_risk"} <= set(body)
    assert body["triage"]["scam_category"] == UPI_TRAP and body["triage"]["risk_level"] == "critical"
    assert body["results"][0]["triage"]["scam_category"] == UPI_TRAP
    assert any("1930" in a for a in body["triage"]["recommended_actions"])


def test_api_existing_endpoints_still_behave(client):
    assert client.get("/health").status_code == 200
    assert client.post("/api/scan/url", json={"url": "javascript:alert(1)", **STATIC}).status_code == 422
    assert client.post("/api/scan/qr", files={"file": ("x.png", b"nope", "image/png")}).status_code == 422
