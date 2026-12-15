"""Phase 2 sandbox API/orchestration tests (the browser worker is mocked; see test_sandbox_live.py for real Chromium)."""
import subprocess
import sys
import threading
import time

import pytest

from app import sandbox
from app.sandbox import WorkerReport
from app.schemas import BlockedRequest, DownloadAttempt

API_KEY = "test-key-0123456789-abcdef-0123456789"  # same value as conftest.py
BODY = {"url": "https://example.com/", "static_scan": False}


def fail_if_worker_runs(monkeypatch):
    def boom(url):
        raise AssertionError("worker must not start for blocked targets")
    monkeypatch.setattr(sandbox, "_run_worker", boom)


def test_route_does_not_exist_unless_enabled(client):
    assert client.post("/api/scan/sandbox", json=BODY).status_code == 404


def test_enabled_sandbox_needs_the_api_key(make_client, auth):
    c = make_client(env="production", api_key=API_KEY, sandbox_enabled=True)
    assert c.post("/api/scan/sandbox", json=BODY).status_code == 401
    assert c.post("/api/scan/sandbox", json=BODY, headers={"X-API-Key": "nope-nope-nope-nope"}).status_code == 401


def test_sandbox_disabled_in_production_without_key_fails_closed(make_client):
    assert make_client(env="production", sandbox_enabled=True).post("/api/scan/sandbox", json=BODY).status_code == 503


def test_sandbox_not_reachable_from_remote_clients_without_key():
    from fastapi.testclient import TestClient
    from app.main import create_app
    from app.security import Settings
    c = TestClient(create_app(Settings(sandbox_enabled=True)), client=("198.51.100.4", 1), raise_server_exceptions=False)
    assert c.post("/api/scan/sandbox", json=BODY).status_code == 403


@pytest.mark.parametrize("body", [{"url": "https://example.com/", "evil": 1}, {"url": 5}, {"static_scan": False}, {"url": "https://example.com/", "static_scan": "no"}])
def test_sandbox_request_validation(make_client, body):
    assert make_client(sandbox_enabled=True).post("/api/scan/sandbox", json=body).status_code == 422


@pytest.mark.parametrize("url", ["http://127.0.0.1/", "http://10.0.0.1/", "http://169.254.169.254/latest/meta-data/", "http://[::1]/"])
def test_sandbox_blocks_internal_targets_without_starting_worker(make_client, monkeypatch, url):
    fail_if_worker_runs(monkeypatch)
    r = make_client(sandbox_enabled=True).post("/api/scan/sandbox", json={"url": url, "static_scan": False})
    assert r.status_code == 200
    body = r.json()
    assert body["status"] == "blocked" and body["requests_made"] == 0
    assert body["blocked_requests"][0]["reason"] == "internal_address"
    assert "INTERNAL_ADDRESS" in {f["code"] for f in body["risk"]["flags"]}


@pytest.mark.parametrize("ext", ["apk", "exe", "msi", "bat", "ps1", "scr", "jar"])
def test_sandbox_blocks_risky_download_links(make_client, monkeypatch, ext):
    fail_if_worker_runs(monkeypatch)
    r = make_client(sandbox_enabled=True).post("/api/scan/sandbox", json={"url": f"https://example.com/kyc/update.{ext}", "static_scan": False})
    body = r.json()
    assert r.status_code == 200 and body["status"] == "blocked"
    assert body["risk"]["risk_level"] == "critical" and "RISKY_DOWNLOAD" in {f["code"] for f in body["risk"]["flags"]}


def test_sandbox_rejects_bad_schemes_and_single_label_hosts(make_client):
    c = make_client(sandbox_enabled=True)
    for url in ("file:///etc/passwd", "javascript:alert(1)", "http://localhost/", "ftp://example.com/"):
        assert c.post("/api/scan/sandbox", json={"url": url, "static_scan": False}).status_code == 422


def test_sandbox_flags_from_worker_report(make_client, monkeypatch):
    report = WorkerReport(
        status="completed", final_url="https://fake-sbi-refund.example/login", page_title="SBI Refund",
        text_excerpt="Enter your UPI PIN to get your refund", has_password_field=True,
        form_actions=["https://collector.example.net/post", "/local"], blocked_requests=[], requests_made=4,
        external_hosts=["fake-sbi-refund.example"], chromium_sandbox=True,
    )
    monkeypatch.setattr(sandbox, "_run_worker", lambda url: report)
    body = make_client(sandbox_enabled=True).post("/api/scan/sandbox", json={"url": "https://fake-sbi-refund.example/", "static_scan": False}).json()
    codes = {f["code"] for f in body["risk"]["flags"]}
    assert {"PASSWORD_FIELD", "CROSS_DOMAIN_FORM", "SENSITIVE_DATA_REQUEST", "BAIT_KEYWORD"} <= codes
    assert body["cross_domain_form_actions"] == ["collector.example.net"]
    assert body["risk"]["risk_level"] in ("high", "critical")


def test_download_from_worker_makes_result_critical(make_client, monkeypatch):
    report = WorkerReport(status="completed", final_url="https://example.com/", downloads=[
        DownloadAttempt(url="https://example.com/dl", filename="a.apk", reason="page tried to start a file download (cancelled)")])
    monkeypatch.setattr(sandbox, "_run_worker", lambda url: report)
    body = make_client(sandbox_enabled=True).post("/api/scan/sandbox", json=BODY).json()
    assert body["risk"]["risk_level"] == "critical"


def test_sandbox_rate_limited(make_client, monkeypatch):
    monkeypatch.setattr(sandbox, "_run_worker", lambda url: WorkerReport(status="completed", final_url=url))
    c = make_client(sandbox_enabled=True, sandbox_rate_limit_per_minute=2)
    assert [c.post("/api/scan/sandbox", json=BODY).status_code for _ in range(4)] == [200, 200, 429, 429]


def test_sandbox_busy_returns_503(make_client, monkeypatch):
    held = threading.BoundedSemaphore(1)
    held.acquire()
    monkeypatch.setattr(sandbox, "_slots", held)
    r = make_client(sandbox_enabled=True).post("/api/scan/sandbox", json=BODY)
    assert r.status_code == 503 and "retry-after" in r.headers


def test_sandbox_internal_failure_is_generic(make_client, monkeypatch):
    def boom(url):
        raise RuntimeError("/srv/secret/path token=abc123")
    monkeypatch.setattr(sandbox, "_run_worker", boom)
    r = make_client(sandbox_enabled=True).post("/api/scan/sandbox", json=BODY)
    assert r.status_code == 500 and "abc123" not in r.text and "/srv" not in r.text


# ---- worker process supervision ------------------------------------------
def _fake_popen(monkeypatch, code):
    real = subprocess.Popen
    monkeypatch.setattr(sandbox.subprocess, "Popen", lambda cmd, **kw: real([sys.executable, "-c", code], **kw))


def test_worker_that_hangs_is_killed(monkeypatch):
    _fake_popen(monkeypatch, "import time; time.sleep(60)")
    monkeypatch.setattr(sandbox, "WORKER_TIMEOUT_S", 1)
    started = time.time()
    report = sandbox._run_worker("https://example.com/")
    assert report.status == "timeout" and time.time() - started < 15


def test_garbage_worker_output_is_rejected(monkeypatch):
    for code in ("print('hello')", "print('SAFELINK_REPORT:{not json')", "print('SAFELINK_REPORT:{\"status\":\"pwned\",\"final_url\":\"x\"}')"):
        _fake_popen(monkeypatch, code)
        assert sandbox._run_worker("https://example.com/").status == "error"


def test_huge_worker_output_is_discarded(monkeypatch):
    _fake_popen(monkeypatch, "import sys; sys.stdout.write('A' * 400000)")
    assert sandbox._run_worker("https://example.com/").status == "error"


def test_worker_report_schema_is_strict():
    with pytest.raises(Exception):
        WorkerReport(status="completed", final_url="x", requests_made=10_000)
    with pytest.raises(Exception):
        WorkerReport(status="completed", final_url="x" * 5000)
    with pytest.raises(Exception):
        WorkerReport(status="completed", final_url="x", blocked_requests=[BlockedRequest(url="u", reason="internal_address")] * 100)


def test_worker_process_does_not_inherit_secrets(monkeypatch):
    """Spawn the real launcher path but run a probe that prints the environment it received."""
    monkeypatch.setenv("SAFELINK_API_KEY", "must-not-leak-0123456789")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "must-not-leak-aws")
    seen = {}
    real = subprocess.Popen

    def spy(cmd, **kw):
        seen["env"] = dict(kw["env"])
        return real([sys.executable, "-c", "print('SAFELINK_REPORT:{\"status\":\"completed\",\"final_url\":\"https://example.com/\"}')"], **kw)

    monkeypatch.setattr(sandbox.subprocess, "Popen", spy)
    assert sandbox._run_worker("https://example.com/").status == "completed"
    assert not any("must-not-leak" in v for v in seen["env"].values())
    assert "SAFELINK_API_KEY" not in seen["env"]
