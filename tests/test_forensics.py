"""Evasion-detection tests: canonical decoding, subdomain brand spoofing, IDN look-alikes, sensitive action tokens.

All scans here are static (no network): expand=False, check_whois=False, check_ssl=False.
"""
import codecs

import pytest

from app import forensics
from app.netguard import InvalidURLError, bounded_unquote, is_public_ip, normalize_url


def scan(url, **kw):
    opts = {"expand": False, "check_whois": False, "check_ssl": False, **kw}
    return forensics.scan_url(url, **opts)


def codes(result):
    return {f.code for f in result.risk.flags}


def flag(result, code):
    return next(f for f in result.risk.flags if f.code == code)


# ---- canonical decoding --------------------------------------------------
def test_bounded_unquote_is_bounded_and_reports_layers():
    assert bounded_unquote("%70%61%79") == ("pay", 1)
    assert bounded_unquote("%2570ay") == ("pay", 2)            # double encoded
    text, passes = bounded_unquote("%25252570")
    assert passes == 3 and text == "%70"                        # stops after 3 passes, never loops
    assert bounded_unquote("plain") == ("plain", 0)


def test_percent_encoded_host_is_decoded_and_inspected():
    r = scan("http://%70%61%79%74%6d-%6b%79%63.example.com/x")
    assert "paytm-kyc.example.com" in r.normalized_url
    assert {"URL_ENCODING_OBFUSCATION", "SUBDOMAIN_BRAND_SPOOF", "BAIT_KEYWORD"} <= codes(r)


def test_percent_encoded_internal_ip_is_still_blocked():
    assert not is_public_ip(normalize_url("http://%31%32%37.0.0.1/").host)
    r = forensics.scan_url("http://%31%32%37.0.0.1/", expand=True, check_whois=False, check_ssl=False)
    assert "INTERNAL_ADDRESS" in codes(r)


@pytest.mark.parametrize("bad", ["http://exa%2Fmple.com/", "http://a%00b.com/", "http://ex%40ample.com/", "http://exa%20mple.com/",
                                 "http://exa%5Cmple.com/"])
def test_encoded_tricks_in_host_are_rejected(bad):
    with pytest.raises(InvalidURLError):
        normalize_url(bad)


def test_percent_encoded_path_words_are_decoded_for_bait_detection():
    r = scan("https://example.com/%72%65%66%75%6e%64/%6b%79%63")
    assert {"BAIT_KEYWORD", "URL_ENCODING_OBFUSCATION"} <= codes(r)


def test_double_encoding_is_flagged():
    assert "URL_ENCODING_OBFUSCATION" in codes(scan("https://example.com/a?next=%2570%2561%2579"))


def test_normal_percent_encoding_is_not_flagged():
    r = scan("https://example.com/my%20file%2Cname.pdf?q=a%26b")
    assert "URL_ENCODING_OBFUSCATION" not in codes(r)


def test_trailing_dots_and_case_are_normalised_before_comparison():
    assert forensics.inspect_naming("EXAMPLE.com.").registered == "example.com"
    assert forensics.is_shortener("BIT.LY.")
    assert scan("https://www.example.com./").risk.risk_score == 0
    assert normalize_url("https://example。com/").host == "example.com"   # ideographic full stop


# ---- subdomain brand spoofing -------------------------------------------
def test_brand_in_subdomain_chain_is_flagged_critical():
    r = scan("https://accounts.google.com.security-session-check.example.com/signin/v2/identifier")
    f = flag(r, "SUBDOMAIN_BRAND_SPOOF")
    assert f.severity.value == "critical" and f.points >= 40
    assert "example.com" in f.message and "google.com" in f.message
    assert r.risk.risk_level.value in ("high", "critical")


@pytest.mark.parametrize("url,brand", [
    ("https://sbi.secure-kyc.example.net/login", "SBI"),
    ("https://hdfc-netbanking.verify-now.example.org/", "HDFC"),
    ("https://paytm.account-help.example.com/", "PAYTM"),
    ("https://login.microsoft.com.evil-site.example.com/", "microsoft"),
    ("https://appleid.apple.com.example.com/", "apple"),
])
def test_other_brand_spoofs(url, brand):
    f = flag(scan(url), "SUBDOMAIN_BRAND_SPOOF")
    assert f.points >= 32


@pytest.mark.parametrize("url", [
    "https://accounts.google.com/signin/v2/identifier",     # the real thing
    "https://mail.google.co.in/", "https://netbanking.hdfcbank.com/", "https://www.sbi.co.in/",
    "https://login.example.com/", "https://accounts.example.com/", "https://docs.python.org/3/",
    "https://blog.example.co.uk/", "https://secure.example.com/",
])
def test_no_false_positive_on_genuine_or_ordinary_subdomains(url):
    assert "SUBDOMAIN_BRAND_SPOOF" not in codes(scan(url))


def test_stacked_login_words_alone_are_only_a_weak_signal():
    r = scan("https://signin.security-check.example.com/")
    f = flag(r, "SUBDOMAIN_BRAND_SPOOF")
    assert f.points <= 20 and r.risk.risk_level.value in ("low", "medium")


def test_brand_in_registered_domain_keeps_old_flag():
    assert {"BRAND_IMPERSONATION", "NO_HTTPS"} <= codes(scan("http://paytm-kyc-update.xyz/login?refund=1"))


# ---- IDN / homograph ------------------------------------------------------
def test_punycode_apple_lookalike_is_critical():
    r = scan("https://xn--80ak6aa92e.example.com/")
    f = flag(r, "HOMOGLYPH_OR_IDN_RISK")
    assert f.severity.value == "critical" and f.points >= 40 and "apple" in f.message.lower()
    assert "аррӏе" in f.message                                   # shows the decoded look-alike text
    assert r.risk.risk_level.value == "critical"


def test_mixed_script_label_is_high_risk():
    label = codes_label = "pаytm"                            # Latin p,y,t,m + Cyrillic a
    host = codecs.encode(label, "idna").decode("ascii") + ".example.com"
    f = flag(scan(f"https://{host}/"), "HOMOGLYPH_OR_IDN_RISK")
    assert f.points >= 40 and f.severity.value in ("high", "critical")


def test_whole_script_confusable_label_is_high_risk():
    host = codecs.encode("аео", "idna").decode("ascii") + ".example.com"   # Cyrillic 'aeo' look-alikes
    assert flag(scan(f"https://{host}/"), "HOMOGLYPH_OR_IDN_RISK").points >= 30


def test_legitimate_international_domains_are_only_a_small_signal():
    for url in ["https://xn--bcher-kva.example/", "https://xn--e1afmkfd.xn--p1ai/", "https://xn--11b4c3d.com/"]:
        r = scan(url)
        f = flag(r, "HOMOGLYPH_OR_IDN_RISK")
        assert f.points <= 14 and r.risk.risk_level.value == "low", url


def test_broken_punycode_is_flagged_not_crashing():
    r = scan("https://xn--99999999999.example.com/")     # looks like punycode, does not decode
    assert "HOMOGLYPH_OR_IDN_RISK" in codes(r)
    with pytest.raises(InvalidURLError):                  # a trailing hyphen is not a valid label at all
        normalize_url("https://xn--zz-.example.com/")


def test_ascii_domains_never_get_idn_flag():
    assert "HOMOGLYPH_OR_IDN_RISK" not in codes(scan("https://www.example-shop.com/"))


# ---- sensitive action tokens ---------------------------------------------
def test_upi_pin_tail_behind_trust_words_is_flagged():
    r = scan("https://example.com/help/privacy-policy/terms/support/official-verified-portal/update-upi-pin")
    f = flag(r, "SENSITIVE_ACTION_TOKEN")
    assert f.severity.value == "high" and f.points >= 40
    assert "upi-pin" in f.message and "UPI PIN" in f.message and "official" in f.message.lower()
    assert r.risk.risk_level.value in ("high", "critical")


@pytest.mark.parametrize("url", [
    "https://example.com/update-upi-pin", "https://example.com/app/updateupipin", "https://example.com/secure/mpin/reset",
    "https://example.com/wallet/recovery-phrase", "https://example.com/restore/seed-phrase", "https://example.com/cvv",
    "https://example.com/a?step=update-upi-pin", "https://example.com/a?mpin=1234", "https://example.com/a?cvv=123",
    "https://example.com/login/enter-otp", "https://example.com/kyc-update", "https://example.com/verify-account",
    "https://example.com/Update%2DUPI%2DPIN",
])
def test_sensitive_tokens_detected(url):
    assert "SENSITIVE_ACTION_TOKEN" in codes(scan(url)), url


@pytest.mark.parametrize("url", [
    "https://www.pinterest.com/pin/12345/", "https://example.com/pincode-lookup", "https://example.com/blog/how-we-pin-versions",
    "https://example.com/products/spinning-wheel", "https://docs.example.com/api/otp", "https://example.com/docs/guide/otp-setup",
    "https://example.com/mapping/point", "https://example.com/opinion/otpiece", "https://example.com/",
])
def test_ordinary_pages_do_not_trigger_sensitive_token(url):
    assert "SENSITIVE_ACTION_TOKEN" not in codes(scan(url)), url


def test_ordinary_account_pages_stay_low_risk():
    for url in ["https://example.com/account/reset-password", "https://example.com/forgot-password", "https://example.com/login/otp"]:
        assert scan(url).risk.risk_level.value == "low", url


def test_docs_context_halves_strong_tokens():
    r = scan("https://example.com/docs/upi-pin-setup")
    assert r.risk.risk_level.value == "low"


def test_official_domains_are_not_flagged_for_their_own_pages():
    assert "SENSITIVE_ACTION_TOKEN" not in codes(scan("https://www.sbi.co.in/web/personal-banking/update-upi-pin"))


# ---- robustness -----------------------------------------------------------
WEIRD = [
    "https://" + "a." * 60 + "com/", "https://example.com/" + "%25" * 300, "https://example.com/?" + "a=%zz&" * 50,
    "https://xn--" + "a" * 50 + ".com/", "https://‮example.com/", "https://example.com/‮", "https://[::1]/%2e%2e/",
    "https://example.com/%00%0d%0a", "https://example.com/" + "/".join(["update-upi-pin"] * 100),
]


@pytest.mark.parametrize("url", WEIRD)
def test_weird_inputs_never_crash(url):
    try:
        r = scan(url)
    except InvalidURLError:
        return
    assert 0 <= r.risk.risk_score <= 100
