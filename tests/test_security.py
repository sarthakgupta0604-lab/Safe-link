"""Security regression tests: auth, rate limiting, body limits, strict validation, safe errors, no control plane."""
import re
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app import __main__ as launcher
from app import forensics
from app.main import create_app
from app.security import ConfigError, RateLimiter, Settings

STATIC = {"url": "https://example.com/", "expand": False, "check_whois": False, "check_ssl": False}
APP_DIR = Path(__file__).resolve().parent.parent / "app"


# ---- health & auth --------------------------------------------------------
def test_health_is_public_and_minimal_in_production(prod_client):
    r = prod_client.get("/health")
    assert r.status_code == 200 and r.json() == {"status": "ok"}


def test_health_local_ok(client):
    assert client.get("/health").status_code == 200


def test_api_requires_key_when_configured(prod_client, auth):
    assert prod_client.post("/api/scan/url", json=STATIC).status_code == 401
    assert prod_client.post("/api/scan/url", json=STATIC, headers={"X-API-Key": "wrong-key-wrong-key-123"}).status_code == 401
    assert prod_client.post("/api/scan/url", json=STATIC, headers={"X-API-Key": ""}).status_code == 401
    assert prod_client.post("/api/scan/url", json=STATIC, headers=auth).status_code == 200


def test_key_is_checked_on_qr_endpoint_too(prod_client):
    r = prod_client.post("/api/scan/qr", files={"file": ("x.png", b"123", "image/png")})
    assert r.status_code == 401


def test_production_without_key_fails_closed(make_client):
    c = make_client(env="production")
    assert c.post("/api/scan/url", json=STATIC).status_code == 503
    assert c.get("/health").status_code == 200


def test_local_without_key_only_accepts_loopback_clients():
    app = create_app(Settings())
    remote = TestClient(app, client=("203.0.113.9", 5555), raise_server_exceptions=False)
    assert remote.post("/api/scan/url", json=STATIC).status_code == 403
    local = TestClient(app, client=("127.0.0.1", 5555), raise_server_exceptions=False)
    assert local.post("/api/scan/url", json=STATIC).status_code == 200


def test_auth_error_does_not_reveal_whether_key_exists(prod_client):
    r = prod_client.post("/api/scan/url", json=STATIC)
    assert r.json() == {"detail": "Authentication required."}


# ---- rate limiting --------------------------------------------------------
def test_rate_limit_returns_429_with_retry_after(make_client):
    c = make_client(rate_limit_per_minute=3)
    codes = [c.post("/api/scan/url", json=STATIC).status_code for _ in range(5)]
    assert codes[:3] == [200, 200, 200] and codes[3:] == [429, 429]
    r = c.post("/api/scan/url", json=STATIC)
    assert int(r.headers["retry-after"]) >= 1


def test_failed_logins_are_rate_limited_too(make_client):
    c = make_client(env="production", api_key="k" * 32, rate_limit_per_minute=3)
    codes = [c.post("/api/scan/url", json=STATIC, headers={"X-API-Key": "guess-%d-xxxxxxxxxxxx" % i}).status_code
             for i in range(5)]
    assert codes == [401, 401, 401, 429, 429]


def test_rate_limiter_unit_window():
    now = [0.0]
    rl = RateLimiter(limit=2, window=10, clock=lambda: now[0])
    assert rl.hit("a") is None and rl.hit("a") is None
    assert rl.hit("a") is not None          # third hit inside the window is refused
    assert rl.hit("b") is None              # other clients unaffected
    now[0] = 10.5
    assert rl.hit("a") is None              # window slid forward


# ---- body size limits -----------------------------------------------------
def test_oversized_json_rejected_by_content_length(client):
    r = client.post("/api/scan/url", content=b'{"url":"' + b"a" * 20_000 + b'"}', headers={"Content-Type": "application/json"})
    assert r.status_code == 413


def test_oversized_streamed_json_rejected_without_content_length(client):
    def chunks():
        for _ in range(10):
            yield b" " * 4096
    r = client.post("/api/scan/url", content=chunks(), headers={"Content-Type": "application/json"})
    assert r.status_code == 413


def test_oversized_qr_upload_rejected(client):
    r = client.post("/api/scan/qr", files={"file": ("big.png", b"\x89PNG" + b"0" * (6 * 1024 * 1024), "image/png")})
    assert r.status_code == 413


def test_oversized_url_field_rejected(client):
    r = client.post("/api/scan/url", json={**STATIC, "url": "https://example.com/" + "a" * 3000})
    assert r.status_code == 422


# ---- strict validation ----------------------------------------------------
@pytest.mark.parametrize("body", [
    {**STATIC, "admin": True},                  # unknown field
    {**STATIC, "expand": "yes"},                # string is not a bool
    {**STATIC, "check_ssl": 1},                 # int is not a bool
    {"url": 123},                               # wrong type
    {"url": ["https://example.com"]},
    {"url": "ab"},                              # too short
    {"expand": False},                          # missing url
    {},
])
def test_strict_request_validation(client, body):
    assert client.post("/api/scan/url", json=body).status_code == 422


@pytest.mark.parametrize("content", [b"not json", b"[1,2,3]", b"null", b'{"url":'])
def test_malformed_json_bodies(client, content):
    r = client.post("/api/scan/url", content=content, headers={"Content-Type": "application/json"})
    assert r.status_code == 422


def test_wrong_content_type_and_methods(client):
    assert client.post("/api/scan/url", content=b"url=x", headers={"Content-Type": "text/plain"}).status_code == 422
    assert client.get("/api/scan/url").status_code == 405
    assert client.put("/api/scan/url", json=STATIC).status_code == 405


def test_qr_endpoint_malformed_inputs(client):
    assert client.post("/api/scan/qr").status_code == 422
    assert client.post("/api/scan/qr", files={"file": ("x.png", b"", "image/png")}).status_code == 400
    assert client.post("/api/scan/qr", files={"file": ("x.png", b"GIF89a-not-really", "image/png")}).status_code == 422
    assert client.post("/api/scan/qr", json={"file": "x"}).status_code == 422


def test_validation_errors_never_echo_input(client):
    marker = "SECRET_MARKER_8f3a"
    for body in ({"url": ["https://example.com/" + marker]}, {**STATIC, marker: marker}, {"url": marker * 400}):
        r = client.post("/api/scan/url", json=body)
        assert r.status_code == 422
        assert marker not in r.text
        assert "input" not in r.json() and "Traceback" not in r.text


# ---- safe error handling --------------------------------------------------
def test_unexpected_exception_returns_generic_500(client, monkeypatch):
    def boom(*a, **k):
        raise RuntimeError("secret /home/sarth/.env password=hunter2 Traceback")
    monkeypatch.setattr(forensics, "scan_url", boom)
    r = client.post("/api/scan/url", json=STATIC)
    assert r.status_code == 500
    assert r.json() == {"detail": "Internal error while scanning. Please try again."}
    for leak in ("hunter2", "/home", "Traceback", "RuntimeError", ".env"):
        assert leak not in r.text


def test_security_headers_present(prod_client, client):
    r = prod_client.get("/health")
    assert r.headers["x-content-type-options"] == "nosniff"
    assert r.headers["x-frame-options"] == "DENY"
    assert r.headers["cache-control"] == "no-store"
    assert "default-src 'none'" in r.headers["content-security-policy"]
    assert "content-security-policy" not in client.get("/health").headers  # would break local /docs


# ---- no public control plane ---------------------------------------------
def test_docs_and_schema_only_in_local_dev(prod_client, client):
    for path in ("/docs", "/redoc", "/openapi.json"):
        assert prod_client.get(path).status_code == 404, path
    assert client.get("/docs").status_code == 200
    assert client.get("/openapi.json").status_code == 200


def test_only_expected_routes_exist(make_client):
    allowed = {
        "/health",
        "/api/scan/url",
        "/api/scan/qr",
        "/docs",
        "/openapi.json",
        "/docs/oauth2-redirect",
        "/check/link",
        "/check/media",
        "/check/message",
        "/owner/status",
        "/",
        "/styles.css",
        "/app.js",
        "/theme.js",
        "/logo.svg",
    }
    for c in (make_client(), make_client(env="production", api_key="k" * 32)):
        paths = {getattr(r, "path", None) for r in c.app.routes}
        assert paths <= allowed, paths - allowed


@pytest.mark.parametrize("path", ["/admin", "/debug", "/config", "/metrics", "/env", "/.env", "/internal/updates",
                                  "/api/admin", "/api/config", "/api/debug", "/api/scan/sandbox", "/bug_report.md",
                                  "/static/bug_report.md", "/../bug_report.md", "/shutdown", "/reload"])
def test_no_control_or_file_routes(prod_client, auth, path):
    assert prod_client.get(path, headers=auth).status_code in (404, 405)
    assert prod_client.post(path, headers=auth).status_code in (404, 405)

# ---- configuration --------------------------------------------------------
def test_settings_defaults_are_safe(monkeypatch):
    s = Settings.from_env()
    assert s.is_local and s.api_key is None and s.sandbox_enabled is False and s.docs_enabled


def test_unknown_environment_name_is_treated_as_production(monkeypatch):
    monkeypatch.setenv("SAFELINK_ENV", "staging-ish")
    s = Settings.from_env()
    assert not s.is_local and not s.docs_enabled


def test_short_api_key_refused_without_echoing_it(monkeypatch):
    monkeypatch.setenv("SAFELINK_API_KEY", "short-key")
    with pytest.raises(ConfigError) as exc:
        Settings.from_env()
    assert "short-key" not in str(exc.value)


def test_bad_numeric_settings_refused(monkeypatch):
    monkeypatch.setenv("SAFELINK_RATE_LIMIT", "lots")
    with pytest.raises(ConfigError):
        Settings.from_env()
    monkeypatch.setenv("SAFELINK_RATE_LIMIT", "0")
    with pytest.raises(ConfigError):
        Settings.from_env()


def test_default_bind_is_loopback_and_public_bind_needs_opt_in_and_key():
    assert launcher.DEFAULT_HOST == "127.0.0.1"
    assert launcher.check_bind("127.0.0.1", {}) is None
    assert launcher.check_bind("0.0.0.0", {}) is not None
    assert launcher.check_bind("0.0.0.0", {"SAFELINK_ALLOW_PUBLIC_BIND": "1"}) is not None
    assert launcher.check_bind("0.0.0.0", {"SAFELINK_ALLOW_PUBLIC_BIND": "1", "SAFELINK_API_KEY": "k" * 20}) is None


# ---- secrets hygiene ------------------------------------------------------
SECRET_PATTERNS = [
    re.compile(r"""(?i)\b(api[_-]?key|secret|token|password|passwd)\b\s*[:=]\s*["'][A-Za-z0-9_\-+/=]{12,}["']"""),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
    re.compile(r"\bsk-[A-Za-z0-9]{20,}"),
    re.compile(r"\bghp_[A-Za-z0-9]{30,}"),
]


def test_no_hardcoded_secrets_in_app_code():
    offenders = []
    for path in APP_DIR.rglob("*.py"):
        text = path.read_text(encoding="utf-8")
        for pattern in SECRET_PATTERNS:
            if pattern.search(text):
                offenders.append(f"{path.name}: {pattern.pattern[:30]}")
    assert not offenders, offenders


def test_gitignore_protects_bug_report_and_env():
    gi = (APP_DIR.parent / ".gitignore").read_text(encoding="utf-8").splitlines()
    assert "bug_report.md" in gi and ".env" in gi


def test_413_responses_also_carry_security_headers(client):
    r = client.post("/api/scan/url", content=b"x" * 20_000, headers={"Content-Type": "application/json"})
    assert r.status_code == 413 and r.headers["x-content-type-options"] == "nosniff"
