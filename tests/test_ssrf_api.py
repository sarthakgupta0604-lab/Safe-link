"""SSRF regression tests through the public API. No test here ever opens a real network connection."""
import httpx
import pytest

from app import forensics
from app.netguard import UnsafeTargetError, assert_public_host as real_assert

NO_NET = {"expand": True, "check_whois": False, "check_ssl": False}

INTERNAL_URLS = [
    "http://127.0.0.1/", "http://127.0.0.1:8080/admin", "http://10.0.0.1/", "http://10.255.255.255/",
    "http://169.254.169.254/latest/meta-data/", "http://192.168.1.1/", "http://172.16.0.5/", "http://[::1]/",
    "http://[::ffff:127.0.0.1]/", "http://[::ffff:a9fe:a9fe]/", "http://0.0.0.0/", "http://100.64.0.1/",
    "http://[64:ff9b::7f00:1]/", "http://user:pass@127.0.0.1/", "http://example.com@10.0.0.1/",
    "https://127.0.0.1/", "http://10.0.0.1:22/",
]
UNPARSEABLE_OR_SINGLE_LABEL = [
    "http://localhost", "http://localhost/", "http://localhost:8000/", "http://2130706433/", "http://0x7f000001/",
    "file:///etc/passwd", "ftp://127.0.0.1/", "gopher://127.0.0.1/", "javascript:alert(1)", "data:text/html,x",
]


@pytest.fixture
def forbid_outbound_http(monkeypatch):
    """Fail the test if the scanner ever tries to send an HTTP request."""
    def boom(*a, **k):
        raise AssertionError("scanner attempted an outbound HTTP request to an internal target!")
    monkeypatch.setattr(httpx.Client, "stream", boom)   # only the scanner uses .stream(); the TestClient does not


@pytest.mark.parametrize("url", INTERNAL_URLS)
def test_internal_ip_targets_are_flagged_and_never_contacted(client, forbid_outbound_http, url):
    r = client.post("/api/scan/url", json={"url": url, **NO_NET})
    assert r.status_code == 200, r.text
    codes = {f["code"] for f in r.json()["risk"]["flags"]}
    assert "INTERNAL_ADDRESS" in codes
    assert r.json()["risk"]["risk_score"] >= 30


@pytest.mark.parametrize("url", UNPARSEABLE_OR_SINGLE_LABEL)
def test_localhost_and_non_http_schemes_rejected(client, forbid_outbound_http, url):
    assert client.post("/api/scan/url", json={"url": url, **NO_NET}).status_code == 422


@pytest.mark.parametrize("url", ["http://127.1/", "http://0x7f.0.0.1/", "http://0177.0.0.1/", "http://foo.localhost/",
                                 "http://localhost.localdomain/"])
def test_tricky_loopback_spellings_never_cause_a_connection(client, forbid_outbound_http, url):
    r = client.post("/api/scan/url", json={"url": url, **NO_NET})
    assert r.status_code in (200, 422)
    if r.status_code == 200:
        codes = {f["code"] for f in r.json()["risk"]["flags"]}
        assert codes & {"INTERNAL_ADDRESS", "DOMAIN_NOT_RESOLVING"}


def test_tls_inspection_also_refuses_internal_hosts():
    for host in ("127.0.0.1", "10.0.0.1", "169.254.169.254"):
        info = forensics.inspect_ssl(host)
        assert info.connected is False and "internal" in (info.error or "").lower()


def test_internal_check_ssl_through_api_does_not_connect(client, monkeypatch):
    import socket
    def boom(*a, **k):
        raise AssertionError("socket connection attempted")
    monkeypatch.setattr(socket, "create_connection", boom)
    r = client.post("/api/scan/url", json={"url": "https://10.0.0.1/", "expand": False, "check_whois": False, "check_ssl": True})
    assert r.status_code == 200


# ---- redirect hops --------------------------------------------------------
def _scan_with_redirects(monkeypatch, routes):
    """Run scan_url with a fake network: ``routes`` maps host -> (status, Location) or an IP-resolution error."""
    real_client = httpx.Client

    def handler(request: httpx.Request) -> httpx.Response:
        status, location = routes[request.url.host]
        return httpx.Response(status, headers={"location": location} if location else {})

    def fake_resolve(host, port):
        if host in ("internal-name.test",):
            raise UnsafeTargetError("internal")
        if host.endswith(".test"):
            return ["93.184.216.34"]
        return real_assert(host, port)

    monkeypatch.setattr(forensics, "assert_public_host", fake_resolve)
    monkeypatch.setattr(forensics.httpx, "Client", lambda **kw: real_client(transport=httpx.MockTransport(handler), **kw))
    return forensics.scan_url("https://short.test/x", check_whois=False, check_ssl=False)


@pytest.mark.parametrize("target", ["http://169.254.169.254/latest/meta-data/", "http://127.0.0.1:8000/admin",
                                    "http://10.0.0.7/", "http://internal-name.test/"])
def test_redirect_hop_to_internal_address_is_blocked(monkeypatch, target):
    result = _scan_with_redirects(monkeypatch, {"short.test": (302, target)})
    codes = {f.code for f in result.risk.flags}
    assert "INTERNAL_ADDRESS" in codes
    assert any(h.note and "blocked" in h.note for h in result.redirect_chain)
    assert len(result.redirect_chain) == 2  # first hop followed, second hop refused


def test_multi_hop_chain_to_internal_is_blocked(monkeypatch):
    routes = {"short.test": (301, "https://hop2.test/"), "hop2.test": (302, "http://10.1.1.1/")}
    result = _scan_with_redirects(monkeypatch, routes)
    assert "INTERNAL_ADDRESS" in {f.code for f in result.risk.flags}


def test_redirect_loop_is_cut_off(monkeypatch):
    result = _scan_with_redirects(monkeypatch, {"short.test": (302, "https://short.test/again")})
    assert len(result.redirect_chain) <= forensics.MAX_REDIRECTS + 1
    assert "REDIRECT_LOOP" in {f.code for f in result.risk.flags}


def test_redirect_to_non_http_scheme_is_refused(monkeypatch):
    result = _scan_with_redirects(monkeypatch, {"short.test": (302, "file:///etc/passwd")})
    assert "BAD_REDIRECT" in {f.code for f in result.risk.flags}
