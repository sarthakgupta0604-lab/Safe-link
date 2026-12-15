"""Update/advisory checker tests - fully offline."""
import json

from app import security_updates as su


def test_python_version_rules():
    assert su.check_python((3, 9, 18))[1][0]["severity"] == "error"
    assert su.check_python((3, 10, 14))[1][0]["severity"] == "warning"
    assert su.check_python((3, 12, 1))[1] == []


def test_read_requirements_parses_names_and_ignores_comments(tmp_path):
    f = tmp_path / "requirements.txt"
    f.write_text("# hi\nfastapi>=0.115,<1.0\nuvicorn[standard]>=0.30  # server\n-r other.txt\n\nPython_Whois>=0.9\n", encoding="utf-8")
    assert [n for n, _ in su.read_requirements(f)] == ["fastapi", "uvicorn", "python-whois"]
    assert su.read_requirements(tmp_path / "missing.txt") == []


def test_requirement_checks():
    reqs = [("fastapi", "fastapi>=0.115,<1.0"), ("rapidfuzz", "rapidfuzz>=3.6,<4.0"), ("pyzbar", "pyzbar>=0.1.9")]
    rows, findings = su.check_requirements({"fastapi": "0.100.0", "rapidfuzz": "3.9.0"}, reqs)
    kinds = {(f["target"], f["severity"]) for f in findings}
    assert kinds == {("fastapi", "error"), ("pyzbar", "error")}   # too old + missing; rapidfuzz fine
    assert len(rows) == 3


def test_advisory_comparison():
    adv = [{"package": "fastapi", "fixed_in": "0.115.5", "severity": "high", "summary": "CVE-x"},
           {"package": "httpx", "fixed_in": "0.28.0", "severity": "low", "summary": ""},
           {"package": "chromium", "fixed_in": "130.0", "severity": "high", "summary": "old browser"},
           {"package": "absent", "fixed_in": "9", "severity": "high", "summary": ""}]
    found = su.apply_advisories(adv, {"fastapi": "0.115.0", "httpx": "0.27.2", "chromium": "158.0.1"})
    assert [(f["target"], f["severity"]) for f in found] == [("fastapi", "error"), ("httpx", "warning")]


def test_load_advisories_from_file_and_validation(tmp_path):
    good = tmp_path / "adv.json"
    good.write_text(json.dumps({"advisories": [{"package": "FastAPI", "fixed_in": "1.0"}, {"package": 5}, "junk"]}))
    items, why = su.load_advisories(str(good), 5, offline=False)
    assert why is None and [i["package"] for i in items] == ["fastapi"]

    bad = tmp_path / "bad.json"
    bad.write_text("{not json")
    items, why = su.load_advisories(str(bad), 5, False)
    assert items == [] and why

    big = tmp_path / "big.json"
    big.write_bytes(b" " * (su.ADVISORY_MAX_BYTES + 10))
    assert su.load_advisories(str(big), 5, False)[0] == []

    assert su.load_advisories(None, 5, False) == ([], None)


def test_advisory_urls_must_be_https_and_respect_offline():
    assert "https" in su.load_advisories("http://example.com/feed.json", 5, False)[1]
    assert "offline" in su.load_advisories("https://example.com/feed.json", 5, True)[1]


def test_outdated_and_audit_degrade_gracefully(monkeypatch):
    monkeypatch.setattr(su, "_run", lambda cmd, timeout: None)  # simulates timeout / no network
    rows, why = su.check_outdated({"fastapi"}, 1)
    assert rows == [] and why
    monkeypatch.setattr(su.importlib.util, "find_spec", lambda name: None)
    assert su.check_pip_audit(1)[1].startswith("pip-audit is not installed")


def test_outdated_filters_to_direct_dependencies(monkeypatch):
    class P:
        returncode = 0
        stdout = json.dumps([{"name": "FastAPI", "version": "0.1", "latest_version": "0.2"},
                             {"name": "some-transitive", "version": "1", "latest_version": "2"}])
    monkeypatch.setattr(su, "_run", lambda cmd, timeout: P())
    rows, why = su.check_outdated({"fastapi"}, 1)
    assert why is None and [r["package"] for r in rows] == ["fastapi"]


def test_run_checks_offline_never_shells_out_to_pip(monkeypatch, tmp_path):
    def boom(*a, **k):
        raise AssertionError("pip must not be called in offline mode")
    monkeypatch.setattr(su, "_run", boom)
    monkeypatch.setattr(su, "check_browser", lambda deep: ({"playwright": None}, [], "skipped in test"))
    req = tmp_path / "requirements.txt"
    req.write_text("pytest>=1\n", encoding="utf-8")
    report = su.run_checks(offline=True, requirements_path=req)
    assert report["offline"] is True and "findings" in report and "generated_at" in report
    assert any("offline" in s for s in report["skipped"])
    json.dumps(report)  # must be serialisable


def test_cli_exit_code_reflects_errors(monkeypatch, capsys):
    monkeypatch.setattr(su, "run_checks", lambda **k: {"generated_at": "t", "offline": True, "python": {"version": "3"}, "browser": {},
                                                       "findings": [{"severity": "error", "category": "x", "target": "y", "summary": "z"}], "skipped": []})
    assert su.main(["--offline"]) == 1
    assert "[ERROR]" in capsys.readouterr().out
