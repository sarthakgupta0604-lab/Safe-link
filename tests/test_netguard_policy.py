"""netguard + sandbox policy unit tests (no network, no browser, no FastAPI needed)."""
import pytest

from app import sandbox_policy as pol
from app.netguard import (
    DnsResolutionError, InvalidURLError, UnsafeTargetError, assert_public_host, is_public_ip, normalize_url,
)

INTERNAL_IPS = [
    "127.0.0.1", "127.255.255.254", "10.0.0.1", "10.255.255.255", "172.16.0.1", "172.31.255.255",
    "192.168.0.1", "169.254.169.254", "169.254.0.1", "100.64.0.1", "0.0.0.0", "224.0.0.1",
    "::1", "::", "fe80::1", "fc00::1", "fd12:3456::1",
    "::ffff:127.0.0.1", "::ffff:10.0.0.5", "::ffff:169.254.169.254",
    "64:ff9b::7f00:1", "2002:7f00:1::1",        # IPv4 hidden in NAT64 / 6to4 addresses
]


@pytest.mark.parametrize("ip", INTERNAL_IPS)
def test_internal_addresses_are_not_public(ip):
    assert not is_public_ip(ip)


@pytest.mark.parametrize("ip", ["8.8.8.8", "1.1.1.1", "93.184.216.34", "2606:4700:4700::1111"])
def test_public_addresses_are_public(ip):
    assert is_public_ip(ip)


def test_garbage_is_not_public():
    for junk in ["", "abc", "999.1.1.1", "1.2.3"]:
        assert not is_public_ip(junk)


@pytest.mark.parametrize("ip", ["127.0.0.1", "10.1.2.3", "169.254.169.254", "::1"])
def test_assert_public_host_refuses_ip_literals_without_dns(ip):
    with pytest.raises(UnsafeTargetError):
        assert_public_host(ip, 80)


@pytest.mark.parametrize("bad", [
    "", "   ", "javascript:alert(1)", "data:text/html,x", "file:///etc/passwd", "ftp://example.com/",
    "gopher://example.com/", "http://localhost", "http://exa mple.com", "http://example.com/\x00",
    "http://" + "a" * 300 + ".com", "https://" + "x" * 2100, "http://[::1", "http://example.com:99999/",
    "http://-bad-.com/", "http://exa_mple!.com/",
])
def test_malformed_urls_rejected(bad):
    with pytest.raises(InvalidURLError):
        normalize_url(bad)


def test_normalize_keeps_ip_literals_for_the_guard_to_judge():
    assert normalize_url("http://127.0.0.1:8080/x").host == "127.0.0.1"
    assert normalize_url("http://[::1]/").host == "::1"
    assert normalize_url("EXAMPLE.com/a#frag").url == "https://example.com/a"


# ---- sandbox policy --------------------------------------------------------
def allow(host, port):
    return []


def deny(host, port):
    raise UnsafeTargetError("internal")


def nodns(host, port):
    raise DnsResolutionError("no dns")


@pytest.mark.parametrize("url", ["file:///etc/passwd", "ftp://example.com/x", "javascript:alert(1)",
                                 "data:text/html,hi", "chrome://settings", "about:blank", "blob:https://x/y"])
def test_policy_blocks_non_http_schemes(url):
    assert pol.check_request_url(url, allow) == "bad_scheme"


def test_policy_blocks_internal_and_dns_failures():
    assert pol.check_request_url("https://example.com/", deny) == "internal_address"
    assert pol.check_request_url("https://example.com/", nodns) == "dns_failure"
    assert pol.check_request_url("https://example.com/", allow) is None


@pytest.mark.parametrize("url", ["http://127.0.0.1/", "http://10.0.0.1/", "http://169.254.169.254/latest/meta-data/",
                                 "http://[::1]/", "http://192.168.1.1:8080/"])
def test_policy_blocks_ip_literals_with_real_resolver(url):
    assert pol.check_request_url(url) == "internal_address"


@pytest.mark.parametrize("ext", ["apk", "exe", "msi", "bat", "ps1", "scr", "jar"])
@pytest.mark.parametrize("template", [
    "https://example.com/files/app.{e}", "https://example.com/files/APP.{e.upper}", "https://example.com/dl.php?file=kyc.{e}",
    "https://example.com/dl.php?file=kyc.{e}&x=1", "https://example.com/a%2E{e}", "https://example.com/a%252E{e}",
    "https://example.com/files/app.{e}.", "https://example.com/files/app.{e}?token=1", "https://example.com/files/app.{e};v=1",
])
def test_policy_blocks_risky_downloads(ext, template):
    url = template.replace("{e.upper}", ext.upper()).replace("{e}", ext)
    assert pol.check_request_url(url, allow) == "risky_download", url


@pytest.mark.parametrize("url", [
    "https://example.com/", "https://example.com/page.html", "https://example.com/app.apk.html",
    "https://example.com/apk/guide", "https://example.com/jar-info", "https://example.com/exe", "https://example.com/script.js",
    "https://example.com/doc.pdf", "https://download.example.com/", "https://example.com/?next=/home",
])
def test_policy_allows_normal_urls(url):
    assert pol.check_request_url(url, allow) is None, url


def test_classify_response():
    c = pol.classify_response
    assert c("https://x.com/a", "application/vnd.android.package-archive", None)
    assert c("https://x.com/a", "application/x-msdownload; charset=binary", None)
    assert c("https://x.com/a", "application/octet-stream", 'attachment; filename="update.apk"')
    assert c("https://x.com/a", "application/octet-stream", "attachment; filename*=UTF-8''kyc%2Eexe")
    assert c("https://x.com/setup.msi", "text/html", None)
    assert c("https://x.com/a", "text/html", None) is None
    assert c("https://x.com/a.pdf", "application/pdf", 'attachment; filename="bill.pdf"') is None


def test_worker_env_never_carries_secrets():
    fake = {
        "PATH": "/usr/bin", "TEMP": "/tmp", "HOME": "/home/u", "LOCALAPPDATA": "C:\\Users\\u\\AppData\\Local",
        "SAFELINK_API_KEY": "super-secret-key-value", "AWS_SECRET_ACCESS_KEY": "x", "AWS_ACCESS_KEY_ID": "y",
        "GITHUB_TOKEN": "t", "OPENAI_API_KEY": "k", "ANTHROPIC_API_KEY": "k", "DB_PASSWORD": "p",
        "SESSION_COOKIE": "c", "RANDOM_THING": "r", "PYTHONPATH": "/evil", "HTTPS_PROXY": "http://proxy",
    }
    env = pol.build_worker_env(fake)
    assert env["PATH"] == "/usr/bin" and env["HOME"] == "/home/u"
    for leaked in ["SAFELINK_API_KEY", "AWS_SECRET_ACCESS_KEY", "AWS_ACCESS_KEY_ID", "GITHUB_TOKEN", "OPENAI_API_KEY",
                   "ANTHROPIC_API_KEY", "DB_PASSWORD", "SESSION_COOKIE", "RANDOM_THING", "PYTHONPATH", "HTTPS_PROXY"]:
        assert leaked not in env
    assert "super-secret-key-value" not in " ".join(env.values())


def test_worker_env_from_real_environment_excludes_injected_secret(monkeypatch):
    monkeypatch.setenv("SAFELINK_API_KEY", "should-never-reach-the-browser-0000")
    monkeypatch.setenv("MY_SERVICE_TOKEN", "nope")
    env = pol.build_worker_env()
    assert not any("should-never-reach" in v or v == "nope" for v in env.values())
