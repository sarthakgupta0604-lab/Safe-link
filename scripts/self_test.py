"""scripts/self_test.py - one command to check that SafeLink is healthy.

    python scripts/self_test.py              # everything
    python scripts/self_test.py --offline    # no network use in the update/advisory step
    python scripts/self_test.py --no-live    # skip starting local servers (pytest + security checks only)

Steps
  1. pytest (run as `sys.executable -m pytest`, never pytest.exe)
  2. Live probes: start the API on 127.0.0.1 (random port) and call /health, /api/scan/url, /api/scan/qr
     - once in "local" mode, once in "production" mode (docs must be hidden, API key required)
  3. Security checks: secrets scan, .gitignore, loopback default bind, update/advisory report
  4. Write bug_report.md (git-ignored) if ANYTHING was found; delete it only when everything is clean.

Exit code: 0 = no errors (warnings allowed), 1 = at least one error.
Standard library only, so it still runs when project dependencies are broken.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import secrets
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Optional

ROOT = Path(__file__).resolve().parent.parent
REPORT = ROOT / "bug_report.md"
sys.path.insert(0, str(ROOT))

PYTEST_TIMEOUT = 900
SERVER_START_TIMEOUT = 40
HTTP_TIMEOUT = 20


# --------------------------------------------------------------------------
# Findings
# --------------------------------------------------------------------------
@dataclass
class Finding:
    severity: str            # "error" | "warning"
    category: str            # pytest | endpoint | security | dependency | server | ...
    target: str              # failing test / endpoint / file
    summary: str             # what happened (payload / error)
    root_cause: str = ""     # best guess
    detail: str = ""         # trimmed raw output


@dataclass
class Run:
    findings: list[Finding] = field(default_factory=list)
    skipped: list[str] = field(default_factory=list)
    passed: list[str] = field(default_factory=list)
    secrets_to_hide: set[str] = field(default_factory=set)

    def add(self, *args, **kwargs) -> None:
        self.findings.append(Finding(*args, **kwargs))


ROOT_CAUSES: list[tuple[str, str]] = [
    (r"No module named 'pytest'", "pytest is not installed in this Python. Run: python -m pip install -r requirements-dev.txt"),
    (r"No module named '([\w\.]+)'", "A dependency is missing in this interpreter. Run: python -m pip install -r requirements-dev.txt (and check you are inside the right virtualenv)."),
    (r"libzbar|Unable to find zbar", "System library libzbar is missing (Windows wheels bundle it; Linux: apt install libzbar0; macOS: brew install zbar)."),
    (r"does not satisfy|violates", "An installed package version is outside the range pinned in requirements.txt."),
    (r"Executable doesn't exist|playwright install", "Playwright's Chromium is not installed. Run: python -m playwright install chromium"),
    (r"Address already in use|WinError 10048", "The port is already used by another program."),
    (r"Connection refused|timed out|did not become ready", "The server did not start or crashed at import time - see the server log excerpt."),
    (r"\b401\b", "API key missing or wrong in the probe, or auth middleware is rejecting valid requests."),
    (r"\b403\b", "Loopback-only rule rejected the client (a proxy or non-local address in front of the app?)."),
    (r"\b429\b", "Rate limit hit - raise SAFELINK_RATE_LIMIT or slow the caller."),
    (r"\b413\b", "Request body exceeded the configured size limit."),
    (r"\b422\b", "Request body failed strict validation - the probe payload or the schema changed."),
    (r"\b500\b", "Unhandled server exception - run the server in a terminal and read its log."),
    (r"AssertionError", "A test expectation no longer matches behaviour - compare the assertion with the code under test."),
    (r"ConfigError", "Invalid SAFELINK_* environment configuration."),
]


def guess_root_cause(*texts: str) -> str:
    blob = "\n".join(texts)
    for pattern, cause in ROOT_CAUSES:
        if re.search(pattern, blob, re.IGNORECASE):
            return cause
    return "Unknown - read the detail below and the failing test/endpoint."


def redact(text: str, run: Run) -> str:
    for secret in run.secrets_to_hide:
        if secret:
            text = text.replace(secret, "[REDACTED]")
    text = re.sub(r"(?i)(x-api-key['\"]?\s*[:=]\s*['\"]?)[^\s'\",]+", r"\1[REDACTED]", text)
    return text


def tail(text: str, limit: int = 1800) -> str:
    text = (text or "").strip()
    return text if len(text) <= limit else "...\n" + text[-limit:]


# --------------------------------------------------------------------------
# 1. pytest
# --------------------------------------------------------------------------
def clean_env(extra: Optional[dict[str, str]] = None) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith("SAFELINK_")}
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    if extra:
        env.update(extra)
    return env


def step_pytest(run: Run) -> None:
    cmd = [sys.executable, "-m", "pytest", "-q", "--tb=short", "-rfE", "-p", "no:cacheprovider"]
    try:
        proc = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, timeout=PYTEST_TIMEOUT,
                              env=clean_env(), stdin=subprocess.DEVNULL)
    except subprocess.TimeoutExpired:
        run.add("error", "pytest", "pytest suite", f"The suite did not finish within {PYTEST_TIMEOUT}s.",
                "A test is hanging (network call without timeout, or a stuck browser).")
        return
    out = (proc.stdout or "") + "\n" + (proc.stderr or "")
    summary = next((ln for ln in reversed(out.splitlines()) if re.search(r"\b(passed|failed|error|no tests ran)\b", ln)), "")
    print(f"[pytest] exit={proc.returncode}  {summary.strip()}")

    if proc.returncode == 0:
        run.passed.append(f"pytest: {summary.strip()}")
        return
    if proc.returncode == 5:
        run.add("error", "pytest", "pytest suite", "pytest collected no tests.", "tests/ folder missing or pytest.ini misconfigured.", tail(out))
        return

    failed = [ln.strip() for ln in out.splitlines() if ln.startswith(("FAILED ", "ERROR "))]
    if failed:
        for line in failed[:40]:
            target = line.split(" - ")[0].split(" ", 1)[1]
            why = line.split(" - ", 1)[1] if " - " in line else ""
            run.add("error", "pytest", target, why or "test failed", guess_root_cause(line, why), tail(section_for(out, target)))
    else:  # collection / import errors have no FAILED line
        run.add("error", "pytest", "pytest suite", summary.strip() or "pytest exited with an error.",
                guess_root_cause(out), tail(out))


def section_for(output: str, test_id: str) -> str:
    name = test_id.split("::")[-1].split("[")[0]
    m = re.search(rf"_{{3,}} .*{re.escape(name)}.* _{{3,}}\n(.*?)(?=\n_{{3,}} |\n={{3,}} |\Z)", output, re.DOTALL)
    return m.group(1) if m else ""


# --------------------------------------------------------------------------
# 2. live probes
# --------------------------------------------------------------------------
def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Server:
    """Starts `python -m uvicorn app.main:app` on 127.0.0.1 and stops it afterwards."""

    def __init__(self, env_extra: dict[str, str]):
        self.port = free_port()
        self.base = f"http://127.0.0.1:{self.port}"
        self.env_extra = env_extra
        self.proc: Optional[subprocess.Popen] = None
        self.log_path = ROOT / f".selftest_server_{self.port}.log"

    def __enter__(self) -> "Server":
        cmd = [sys.executable, "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1", "--port", str(self.port),
               "--no-server-header", "--log-level", "warning"]
        self.log = open(self.log_path, "wb")
        self.proc = subprocess.Popen(cmd, cwd=ROOT, env=clean_env(self.env_extra), stdout=self.log, stderr=subprocess.STDOUT,
                                     stdin=subprocess.DEVNULL)
        return self

    def wait_ready(self) -> Optional[str]:
        """Return None when ready, else an error message."""
        deadline = time.time() + SERVER_START_TIMEOUT
        while time.time() < deadline:
            if self.proc.poll() is not None:
                return f"Server exited early with code {self.proc.returncode}."
            try:
                with urllib.request.urlopen(self.base + "/health", timeout=2) as r:
                    if r.status == 200:
                        return None
            except (urllib.error.URLError, OSError):
                time.sleep(0.4)
        return "Server did not become ready in time."

    def log_tail(self) -> str:
        self.log.flush()
        try:
            return tail(self.log_path.read_text(encoding="utf-8", errors="replace"), 1500)
        except OSError:
            return ""

    def __exit__(self, *exc):
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=8)
            except subprocess.TimeoutExpired:
                self.proc.kill()
        self.log.close()
        try:
            self.log_path.unlink()
        except OSError:
            pass


def http(base: str, method: str, path: str, *, json_body: Any = None, raw: Optional[bytes] = None,
         headers: Optional[dict[str, str]] = None) -> tuple[int, dict[str, str], bytes]:
    data = raw if raw is not None else (json.dumps(json_body).encode() if json_body is not None else None)
    hdrs = dict(headers or {})
    if json_body is not None:
        hdrs.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(base + path, data=data, method=method, headers=hdrs)
    try:
        with urllib.request.urlopen(req, timeout=HTTP_TIMEOUT) as r:
            return r.status, {k.lower(): v for k, v in r.headers.items()}, r.read(2_000_000)
    except urllib.error.HTTPError as e:
        return e.code, {k.lower(): v for k, v in e.headers.items()}, e.read(2_000_000)


def multipart(field_name: str, filename: str, content: bytes, ctype: str = "image/png") -> tuple[bytes, str]:
    boundary = "----safelink" + uuid.uuid4().hex
    body = (f"--{boundary}\r\nContent-Disposition: form-data; name=\"{field_name}\"; filename=\"{filename}\"\r\n"
            f"Content-Type: {ctype}\r\n\r\n").encode() + content + f"\r\n--{boundary}--\r\n".encode()
    return body, f"multipart/form-data; boundary={boundary}"


def make_qr_png(text: str) -> Optional[bytes]:
    try:
        import cv2
        qr = cv2.QRCodeEncoder.create().encode(text)
        qr = cv2.copyMakeBorder(cv2.resize(qr, None, fx=6, fy=6, interpolation=cv2.INTER_NEAREST), 40, 40, 40, 40, cv2.BORDER_CONSTANT, value=255)
        ok, buf = cv2.imencode(".png", qr)
        return buf.tobytes() if ok else None
    except Exception:
        return None


@dataclass
class Probe:
    name: str
    method: str
    path: str
    expect: int
    json_body: Any = None
    raw: Optional[bytes] = None
    headers: Optional[dict[str, str]] = None
    check: Optional[Callable[[dict], Optional[str]]] = None   # returns an error string or None


def run_probes(run: Run, server: Server, probes: list[Probe], label: str) -> None:
    for p in probes:
        target = f"{label}: {p.method} {p.path} ({p.name})"
        try:
            status, headers, body = http(server.base, p.method, p.path, json_body=p.json_body, raw=p.raw, headers=p.headers)
        except Exception as exc:
            if p.expect == 413 and re.search(r"reset|broken pipe|aborted", str(exc), re.IGNORECASE):
                run.passed.append(target + " (server closed the connection early, as intended)")
                continue
            run.add("error", "endpoint", target, f"Request failed: {type(exc).__name__}: {exc}", guess_root_cause(str(exc)), server.log_tail())
            continue
        problem: Optional[str] = None
        if status != p.expect:
            problem = f"Expected HTTP {p.expect} but got {status}."
        elif p.check:
            try:
                data = json.loads(body.decode("utf-8")) if body else {}
            except ValueError:
                data = {}
            problem = p.check(data) if data or p.expect != 200 else "Response was not valid JSON."
        text = body.decode("utf-8", "replace")
        if re.search(r"Traceback \(most recent call last\)|File \"[^\"]+\.py\"|/home/|C:\\\\Users", text):
            problem = (problem or "") + " Response leaks internal details (stack trace or file path)."
        if problem:
            run.add("error", "endpoint", target, f"{problem} Body: {tail(text, 400)}", guess_root_cause(problem, str(status)), server.log_tail())
        else:
            run.passed.append(target)


def need_keys(*keys: str) -> Callable[[dict], Optional[str]]:
    def check(data: dict) -> Optional[str]:
        missing = [k for k in keys if k not in data]
        return f"Response is missing field(s): {', '.join(missing)}." if missing else None
    return check


def risk_has(code: str) -> Callable[[dict], Optional[str]]:
    def check(data: dict) -> Optional[str]:
        codes = {f.get("code") for f in data.get("risk", {}).get("flags", [])}
        return None if code in codes else f"Expected flag {code}, got {sorted(c for c in codes if c)}."
    return check


STATIC = {"expand": False, "check_whois": False, "check_ssl": False}


def triage_is(category: str, *, action_has: str = "", min_risks: int = 1) -> Callable[[dict], Optional[str]]:
    """Check the Phase 3 `triage` object on a scan response."""
    def check(data: dict) -> Optional[str]:
        t = data.get("triage")
        if not isinstance(t, dict):
            return "Response has no `triage` object."
        missing = [k for k in ("scam_category", "risk_level", "plain_summary", "potential_risks", "recommended_actions") if k not in t]
        if missing:
            return f"triage is missing field(s): {', '.join(missing)}."
        if t["scam_category"] != category:
            return f"triage category was {t['scam_category']!r}, expected {category!r}."
        if not str(t["plain_summary"]).strip() or len(t["potential_risks"]) < min_risks or not t["recommended_actions"]:
            return "triage text fields are empty."
        if action_has and not any(action_has in a for a in t["recommended_actions"]):
            return f"triage actions do not mention {action_has!r}."
        return None
    return check


def step_triage(run: Run) -> None:
    """No-server check of the deterministic Phase 3 engine (offline, no keys, AI off)."""
    code = r"""
import json
from app import forensics, triage
assert triage.ai_enabled() is False, "AI triage must be off by default"
def t(url):
    return triage.triage_url(forensics.scan_url(url, expand=False, check_whois=False, check_ssl=False))
cases = {
 "https://example.com/": "Safe / Low Risk",
 "https://accounts.google.com.security-session-check.example.com/signin/v2/identifier": "Brand Impersonation / Subdomain Spoofing",
 "https://xn--80ak6aa92e.example.com/": "Obfuscated / Lookalike Domain",
 "https://example.com/help/privacy-policy/terms/support/official-verified-portal/update-upi-pin": "Credential or UPI PIN Harvesting",
 "http://127.0.0.1/": "Internal / Restricted Network Target",
}
out = {}
for url, want in cases.items():
    r = t(url)
    out[url] = [r.scam_category, want, r.source, "1930" in " ".join(r.recommended_actions), bool(r.plain_summary), len(r.potential_risks)]
print(json.dumps(out))
"""
    proc = subprocess.run([sys.executable, "-c", code], cwd=str(ROOT), env=clean_env(), capture_output=True, text=True, timeout=120)
    target = "triage engine (offline, AI off)"
    if proc.returncode != 0:
        run.add("error", "triage", target, tail(proc.stderr or proc.stdout, 400), guess_root_cause(proc.stderr), tail(proc.stderr))
        return
    try:
        out = json.loads(proc.stdout.strip().splitlines()[-1])
    except (ValueError, IndexError):
        run.add("error", "triage", target, "Could not read the triage check output.", "", tail(proc.stdout))
        return
    bad = []
    for url, (got, want, source, has1930, has_summary, n_risks) in out.items():
        if got != want:
            bad.append(f"{url[:60]} -> {got!r}, expected {want!r}")
        if source != "rules" or not has_summary or n_risks < 1:
            bad.append(f"{url[:60]} -> incomplete triage ({source}, risks={n_risks})")
        if want == "Internal / Restricted Network Target" and not has1930:
            bad.append("internal target triage lacks 1930 guidance")
    if bad:
        run.add("error", "triage", target, "; ".join(bad), "The rule engine changed category priorities or lost guidance text.")
    else:
        run.passed.append(target)


def step_live(run: Run) -> None:
    key = secrets.token_urlsafe(32)
    run.secrets_to_hide.add(key)
    qr = make_qr_png("upi://pay?pa=refund@oksbl&pn=Refund&am=2000&tn=cashback")
    qr_body, qr_ctype = multipart("file", "qr.png", qr or b"")
    bad_body, bad_ctype = multipart("file", "x.png", b"not an image")  # body and header must share one boundary

    # ---- local mode (default): docs on, loopback-only, no key needed ----
    with Server({"SAFELINK_ENV": "local"}) as srv:
        err = srv.wait_ready()
        if err:
            run.add("error", "server", "local-mode server start", err, guess_root_cause(err, srv.log_tail()), srv.log_tail())
        else:
            probes = [
                Probe("health", "GET", "/health", 200, check=need_keys("status")),
                Probe("static url scan", "POST", "/api/scan/url", 200, {"url": "http://paytm-kyc-update.xyz/login", **STATIC},
                      check=lambda d: need_keys("risk", "final_url", "domain")(d) or risk_has("SUSPICIOUS_TLD")(d) or triage_is("Brand Impersonation / Subdomain Spoofing", action_has="1930")(d)),
                Probe("benign url triage", "POST", "/api/scan/url", 200, {"url": "https://example.com/", **STATIC}, check=triage_is("Safe / Low Risk")),
                Probe("subdomain spoof", "POST", "/api/scan/url", 200, {"url": "https://accounts.google.com.security-session-check.example.com/signin/v2/identifier", **STATIC},
                      check=lambda d: risk_has("SUBDOMAIN_BRAND_SPOOF")(d) or triage_is("Brand Impersonation / Subdomain Spoofing")(d)),
                Probe("punycode homograph", "POST", "/api/scan/url", 200, {"url": "https://xn--80ak6aa92e.example.com/", **STATIC},
                      check=lambda d: risk_has("HOMOGLYPH_OR_IDN_RISK")(d) or triage_is("Obfuscated / Lookalike Domain")(d)),
                Probe("percent-encoded host", "POST", "/api/scan/url", 200, {"url": "http://%70%61%79%74%6d-%6b%79%63.example.com/x", **STATIC}, check=risk_has("URL_ENCODING_OBFUSCATION")),
                Probe("UPI PIN tail", "POST", "/api/scan/url", 200, {"url": "https://example.com/help/privacy-policy/terms/support/official-verified-portal/update-upi-pin", **STATIC},
                      check=lambda d: risk_has("SENSITIVE_ACTION_TOKEN")(d) or triage_is("Credential or UPI PIN Harvesting", action_has="UPI PIN")(d)),
                Probe("internal IP (127.0.0.1)", "POST", "/api/scan/url", 200, {"url": "http://127.0.0.1:9/", "expand": True, "check_whois": False, "check_ssl": False},
                      check=lambda d: risk_has("INTERNAL_ADDRESS")(d) or triage_is("Internal / Restricted Network Target", action_has="1930")(d)),
                Probe("metadata IP", "POST", "/api/scan/url", 200, {"url": "http://169.254.169.254/latest/meta-data/", "expand": True, "check_whois": False, "check_ssl": False}, check=risk_has("INTERNAL_ADDRESS")),
                Probe("10.0.0.0/8", "POST", "/api/scan/url", 200, {"url": "http://10.0.0.1/", "expand": True, "check_whois": False, "check_ssl": False}, check=risk_has("INTERNAL_ADDRESS")),
                Probe("localhost rejected", "POST", "/api/scan/url", 422, {"url": "http://localhost/", **STATIC}),
                Probe("malformed json", "POST", "/api/scan/url", 422, raw=b"{bad", headers={"Content-Type": "application/json"}),
                Probe("unknown field rejected", "POST", "/api/scan/url", 422, {"url": "https://example.com/", "admin": True, **STATIC}),
                Probe("oversized body", "POST", "/api/scan/url", 413, raw=b'{"url":"' + b"a" * 40_000 + b'"}', headers={"Content-Type": "application/json"}),
                Probe("not an image", "POST", "/api/scan/qr", 422, raw=bad_body, headers={"Content-Type": bad_ctype}),
                Probe("sandbox route absent when disabled", "POST", "/api/scan/sandbox", 404, {"url": "https://example.com/"}),
                Probe("no admin route", "GET", "/admin", 404),
                Probe("no debug route", "GET", "/debug", 404),
                Probe("bug report not served", "GET", "/bug_report.md", 404),
            ]
            run_probes(run, srv, probes, "local")
            if qr:
                # build the header from the SAME boundary as the body
                run_probes(run, srv, [Probe("QR decode", "POST", "/api/scan/qr", 200, raw=qr_body, headers={"Content-Type": qr_ctype},
                                            check=lambda d: need_keys("results", "overall_risk")(d) or triage_is("Fake Payment / UPI Collect Trap", action_has="1930")(d) or (
                                                None if d["overall_risk"]["risk_level"] == "critical" else
                                                f"Scam UPI QR scored {d['overall_risk']['risk_level']}, expected critical."))], "local")
            else:
                run.skipped.append("QR upload probe skipped (OpenCV QR encoder unavailable)")

    # ---- production mode: docs hidden, API key mandatory ----
    with Server({"SAFELINK_ENV": "production", "SAFELINK_API_KEY": key}) as srv:
        err = srv.wait_ready()
        if err:
            run.add("error", "server", "production-mode server start", err, guess_root_cause(err, srv.log_tail()), srv.log_tail())
        else:
            auth = {"X-API-Key": key}
            run_probes(run, srv, [
                Probe("health (no auth needed)", "GET", "/health", 200, check=lambda d: None if d == {"status": "ok"} else f"Unexpected health body {d}"),
                Probe("docs hidden", "GET", "/docs", 404),
                Probe("openapi hidden", "GET", "/openapi.json", 404),
                Probe("redoc hidden", "GET", "/redoc", 404),
                Probe("no key -> 401", "POST", "/api/scan/url", 401, {"url": "https://example.com/", **STATIC}),
                Probe("wrong key -> 401", "POST", "/api/scan/url", 401, {"url": "https://example.com/", **STATIC}, headers={"X-API-Key": "x" * 32}),
                Probe("right key -> 200", "POST", "/api/scan/url", 200, {"url": "https://example.com/", **STATIC}, headers=auth, check=need_keys("risk")),
                Probe("QR needs key", "POST", "/api/scan/qr", 401, raw=qr_body, headers={"Content-Type": qr_ctype}),
                Probe("sandbox absent", "POST", "/api/scan/sandbox", 404, {"url": "https://example.com/"}, headers=auth),
            ], "production")

    # ---- production WITHOUT a key must refuse to serve scans (fail closed) ----
    with Server({"SAFELINK_ENV": "production"}) as srv:
        if srv.wait_ready() is None:
            run_probes(run, srv, [Probe("fail closed without key", "POST", "/api/scan/url", 503, {"url": "https://example.com/", **STATIC})], "production-nokey")


# --------------------------------------------------------------------------
# 3. security & dependency checks
# --------------------------------------------------------------------------
SECRET_PATTERNS = [
    (re.compile(r"""(?i)\b(api[_-]?key|secret|token|password|passwd)\b\s*[:=]\s*["'][A-Za-z0-9_\-+/=]{12,}["']"""), "hard-coded credential"),
    (re.compile(r"AKIA[0-9A-Z]{16}"), "AWS access key id"),
    (re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"), "private key"),
    (re.compile(r"\bsk-[A-Za-z0-9]{20,}"), "API key (sk-...)"),
    (re.compile(r"\bghp_[A-Za-z0-9]{30,}"), "GitHub token"),
]


def step_security(run: Run, offline: bool) -> None:
    # secrets in source
    hits = []
    for path in list((ROOT / "app").rglob("*.py")) + list((ROOT / "scripts").rglob("*.py")):
        text = path.read_text(encoding="utf-8", errors="replace")
        for pattern, label in SECRET_PATTERNS:
            if pattern.search(text):
                hits.append(f"{path.relative_to(ROOT)}: {label}")
    if hits:
        run.add("error", "security", "source secrets scan", "; ".join(hits), "A credential was typed into source code. Move it to an environment variable and rotate it.")
    else:
        run.passed.append("secrets scan: no hard-coded credentials in app/ or scripts/")

    # .gitignore protects private files
    gi = (ROOT / ".gitignore")
    lines = gi.read_text(encoding="utf-8").splitlines() if gi.exists() else []
    missing = [x for x in ("bug_report.md", ".env") if x not in lines]
    if missing:
        run.add("error", "security", ".gitignore", f"Missing entries: {', '.join(missing)}", "Private files could be committed and published. Add them to .gitignore.")
    else:
        run.passed.append(".gitignore protects bug_report.md and .env")

    # loopback default
    try:
        from app import __main__ as launcher
        if launcher.DEFAULT_HOST != "127.0.0.1":
            run.add("error", "security", "app/__main__.py", f"Default host is {launcher.DEFAULT_HOST}", "Dev server would listen on the network.")
        elif launcher.check_bind("0.0.0.0", {}) is None:
            run.add("error", "security", "app/__main__.py", "Public bind allowed without opt-in/API key.", "check_bind() guard was weakened.")
        else:
            run.passed.append("launcher binds to 127.0.0.1 by default and refuses unauthenticated public binds")
    except Exception as exc:
        run.add("error", "security", "app/__main__.py", f"Could not import launcher: {type(exc).__name__}: {exc}", guess_root_cause(str(exc)))

    # update & advisory report
    try:
        from app import security_updates
        report = security_updates.run_checks(offline=True if offline else None, deep_browser=True)
        for f in report["findings"]:
            sev = "error" if f["severity"] == "error" else "warning"
            run.add(sev, f["category"], f["target"], f["summary"], guess_root_cause(f["summary"]) if sev == "error" else
                    "A newer release or an end-of-life notice exists. Upgrade when convenient: python -m pip install -U <package>")
        run.skipped.extend(report["skipped"])
        if not report["findings"]:
            run.passed.append("update check: Python, packages and browser are current")
    except Exception as exc:
        run.add("error", "security", "update check", f"security_updates failed: {type(exc).__name__}: {exc}", guess_root_cause(str(exc)))


# --------------------------------------------------------------------------
# 4. bug_report.md
# --------------------------------------------------------------------------
def write_report(run: Run) -> None:
    now = datetime.now(timezone.utc)
    errors = [f for f in run.findings if f.severity == "error"]
    warnings = [f for f in run.findings if f.severity == "warning"]
    lines = [
        "# SafeLink bug report",
        "",
        "> Private working file generated by `scripts/self_test.py`. It is git-ignored and is never served by the API.",
        "> Do not paste it into public issues without checking it first.",
        "",
        f"- Generated: {now.isoformat(timespec='seconds')} (UTC)",
        f"- Python: {sys.version.split()[0]}",
        f"- Errors: {len(errors)}   Warnings: {len(warnings)}",
        "",
    ]
    for title, group in (("Errors", errors), ("Warnings", warnings)):
        if not group:
            continue
        lines += [f"## {title}", ""]
        for i, f in enumerate(group, 1):
            lines += [
                f"### {i}. [{f.category}] {redact(f.target, run)}",
                "",
                f"- **Time:** {now.strftime('%H:%M:%S')} UTC",
                f"- **Failing target:** `{redact(f.target, run)}`",
                f"- **Payload / error summary:** {redact(f.summary, run)}",
                f"- **Likely root cause:** {f.root_cause or 'Unknown'}",
            ]
            if f.detail:
                lines += ["", "<details><summary>Detail</summary>", "", "```text", redact(tail(f.detail), run), "```", "", "</details>"]
            lines.append("")
    if run.skipped:
        lines += ["## Checks that could not run", ""] + [f"- {redact(s, run)}" for s in run.skipped] + [""]
    REPORT.write_text("\n".join(lines), encoding="utf-8")


def _png_bytes() -> bytes:
    import struct, zlib
    def chunk(kind: bytes, data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data) & 0xFFFFFFFF)
    raw = b"".join(b"\x00" + bytes((30, 120, 200)) * 24 for _ in range(24))
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", 24, 24, 8, 2, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(raw)) + chunk(b"IEND", b""))


def step_phase4(run: Run) -> None:
    """Phase 4 live probes: /check/* routes, web app, zero-retention headers, owner endpoint, extension manifest."""
    owner = secrets.token_urlsafe(32)
    run.secrets_to_hide.add(owner)
    png = _png_bytes()
    exe = b"MZ" + b"\x90" * 58 + b"\x40\x00\x00\x00PE\x00\x00" + b"\x00" * 300
    raw_png = {"Content-Type": "image/png", "X-Filename": "photo.png"}
    kyc = ("Dear SBI customer, your KYC has expired and your account will be blocked today. "
           "Update now at http://sbi-kyc-update.xyz/login or call 9876543210 immediately.")

    def level_in(*levels: str) -> Callable[[dict], Optional[str]]:
        def check(d: dict) -> Optional[str]:
            got = d.get("triage", {}).get("risk_level")
            return None if got in levels else f"triage risk_level was {got!r}, expected one of {levels}."
        return check

    def both(*checks):
        def check(d: dict) -> Optional[str]:
            for c in checks:
                msg = c(d)
                if msg:
                    return msg
            return None
        return check

    def links_include(fragment: str) -> Callable[[dict], Optional[str]]:
        return lambda d: None if any(fragment in l.get("url", "") for l in d.get("links", [])) else f"No extracted link contains {fragment!r}."

    with Server({"SAFELINK_ENV": "local", "SAFELINK_OWNER_TOKEN": owner, "SAFELINK_RATE_LIMIT": "40"}) as srv:
        err = srv.wait_ready()
        if err:
            run.add("error", "server", "phase 4 server start", err, guess_root_cause(err, srv.log_tail()), srv.log_tail())
            return
        probes = [
            Probe("nested open redirect", "POST", "/check/link", 200, {"url": "https://trusted.example/redirect?url=https://evil.example.org/login", **STATIC},
                  check=both(risk_has("NESTED_REDIRECT_URL"), triage_is("Suspicious Redirect / Shortened Link"))),
            Probe("nested proxy path", "POST", "/check/link", 200, {"url": "https://proxy.example/go/https://evil.example.org/login", **STATIC}, check=risk_has("NESTED_REDIRECT_URL")),
            Probe("nested SSRF", "POST", "/check/link", 200, {"url": "https://example.com/x?url=http://169.254.169.254/", **STATIC},
                  check=both(risk_has("INTERNAL_ADDRESS"), triage_is("Internal / Restricted Network Target", action_has="1930"))),
            Probe("benign next=/dashboard", "POST", "/check/link", 200, {"url": "https://example.com/login?next=/dashboard", **STATIC}, check=triage_is("Safe / Low Risk")),
            Probe("clean PNG", "POST", "/check/media", 200, raw=png, headers=raw_png, check=both(need_keys("forensics", "triage"), triage_is("Safe / Low Risk"))),
            Probe("fake .jpg is an EXE", "POST", "/check/media", 200, raw=exe, headers={"Content-Type": "image/jpeg", "X-Filename": "holiday.jpg"},
                  check=both(risk_has("MEDIA_TYPE_MISMATCH"), triage_is("Malware / Untrusted Download Risk", action_has="1930"), level_in("high", "critical"))),
            Probe("fake .png is a ZIP", "POST", "/check/media", 200, raw=b"PK\x03\x04" + b"\x14\x00" * 30, headers=raw_png,
                  check=both(triage_is("Malware / Untrusted Download Risk"), level_in("high", "critical"))),
            Probe("PNG + payload after IEND", "POST", "/check/media", 200, raw=png + b"PK\x03\x04\x14\x00\x00\x00\x08\x00" + b"x" * 40, headers=raw_png,
                  check=both(risk_has("POLYGLOT_APPENDED_PAYLOAD"), triage_is("Malware / Untrusted Download Risk"))),
            Probe("PNG + EXE after IEND", "POST", "/check/media", 200, raw=png + exe, headers=raw_png, check=risk_has("POLYGLOT_APPENDED_PAYLOAD")),
            Probe("empty upload", "POST", "/check/media", 400, raw=b"", headers=raw_png),
            Probe("scam KYC SMS", "POST", "/check/message", 200, {"text": kyc, "channel": "sms"},
                  check=both(links_include("sbi-kyc-update.xyz"), level_in("high", "critical"), triage_is("Bank KYC / OTP Phishing Message", action_has="1930"))),
            Probe("genuine OTP SMS", "POST", "/check/message", 200,
                  {"text": "Your OTP is 482913 for Rs 250. Do not share this OTP with anyone. - HDFC Bank", "channel": "sms"}, check=triage_is("Safe / Low Risk")),
            Probe("bad channel", "POST", "/check/message", 422, {"text": "hello there", "channel": "fax"}),
            Probe("owner: no token", "GET", "/owner/status", 401),
            Probe("owner: wrong token", "GET", "/owner/status", 403, headers={"X-Owner-Token": "wrong-token-0123456789-abcdef"}),
            Probe("owner: valid token", "GET", "/owner/status", 200, headers={"X-Owner-Token": owner},
                  check=lambda d: None if d.get("zero_retention") is True else "owner status must report zero_retention true."),
            Probe("old alias /api/scan/url", "POST", "/api/scan/url", 200, {"url": "https://example.com/", **STATIC}, check=need_keys("risk", "triage")),
        ]
        run_probes(run, srv, probes, "phase4")

        # raw (non-JSON) checks: headers, UI, secrets
        target = "phase4: GET / (web app)"
        status, headers, body = http(srv.base, "GET", "/")
        html = body.decode("utf-8", "replace")
        csp = headers.get("content-security-policy", "")
        if status == 200 and headers.get("content-type", "").startswith("text/html") and "SafeLink" in html and "script-src 'self'" in csp:
            run.passed.append(target)
        else:
            run.add("error", "web", target, f"Web app not served correctly (status {status}, CSP {csp!r}).", "app/web.py or app/web/index.html")
        for path in ("/", "/app.js", "/styles.css", "/logo.svg", "/health", "/check/link"):
            target = f"phase4: zero-retention headers on {path}"
            status, headers, body = http(srv.base, "GET" if path != "/check/link" else "POST", path,
                                         **({"json_body": {"url": "https://example.com/", **STATIC}} if path == "/check/link" else {}))
            missing = [h for h in ("cache-control", "x-content-type-options", "x-frame-options", "referrer-policy") if h not in headers]
            if missing or headers.get("cache-control") != "no-store":
                run.add("error", "security", target, f"Missing/incorrect headers: {missing or 'cache-control=' + headers.get('cache-control', '')}", "app/security.py SecurityHeadersMiddleware")
            else:
                run.passed.append(target)
        target = "phase4: owner token never echoed"
        status, headers, body = http(srv.base, "GET", "/owner/status", headers={"X-Owner-Token": owner})
        if owner.encode() in body:
            run.add("error", "security", target, "GET /owner/status leaked the owner token.", "app/routes.py owner_status")
        else:
            run.passed.append(target)
        target = "phase4: evil Origin refused"
        status, headers, _ = http(srv.base, "POST", "/check/link", json_body={"url": "https://example.com/", **STATIC}, headers={"Origin": "https://evil.example"})
        if status == 403 and "access-control-allow-origin" not in headers:
            run.passed.append(target)
        else:
            run.add("error", "security", target, f"Cross-origin request was not refused (status {status}).", "app/security.py OriginHostGuardMiddleware")
        ext = "chrome-extension://" + "a" * 32
        target = "phase4: extension origin allowed"
        status, headers, _ = http(srv.base, "POST", "/check/link", json_body={"url": "https://example.com/", **STATIC}, headers={"Origin": ext})
        if status == 200 and headers.get("access-control-allow-origin") == ext:
            run.passed.append(target)
        else:
            run.add("error", "security", target, f"Extension origin was not allowed (status {status}).", "app/security.py CORS settings")
        text = srv.log_tail()
        if "sbi-kyc-update.xyz/login" in text or owner in text:
            run.add("error", "security", "phase4: server log redaction", "Server log contains a full URL path or the owner token.", "app/security.py install_log_redaction", text)
        else:
            run.passed.append("phase4: server log has no URL paths or tokens")

    # server without an owner token must fail closed
    with Server({"SAFELINK_ENV": "local"}) as srv:
        err = srv.wait_ready()
        if err:
            run.add("error", "server", "phase 4 no-owner server start", err, guess_root_cause(err, srv.log_tail()), srv.log_tail())
        else:
            run_probes(run, srv, [Probe("owner not configured", "GET", "/owner/status", 503)], "phase4")

    # rate limit: 429 + Retry-After
    with Server({"SAFELINK_ENV": "local", "SAFELINK_RATE_LIMIT": "3"}) as srv:
        err = srv.wait_ready()
        if err:
            run.add("error", "server", "phase 4 rate-limit server start", err, guess_root_cause(err, srv.log_tail()), srv.log_tail())
        else:
            target = "phase4: rate limit returns 429 + Retry-After"
            seen = [http(srv.base, "POST", "/check/message", json_body={"text": "hello there friend"}) for _ in range(6)]
            limited = [h for st, h, _ in seen if st == 429]
            if limited and all(h.get("retry-after", "").isdigit() for h in limited) and seen[0][0] == 200:
                run.passed.append(target)
            else:
                run.add("error", "security", target, f"Statuses were {[st for st, _, _ in seen]}", "app/security.py RateLimiter")

    # extension package
    target = "phase4: extension manifest"
    try:
        manifest = json.loads((ROOT / "extension" / "manifest.json").read_text(encoding="utf-8"))
        files = [manifest["background"]["service_worker"], manifest["action"]["default_popup"], *manifest["icons"].values(),
                 *(js for cs in manifest["content_scripts"] for js in cs["js"])]
        missing = [f for f in files if not (ROOT / "extension" / f).is_file()]
        if manifest.get("manifest_version") != 3 or missing or manifest.get("host_permissions") != ["http://127.0.0.1:8000/*"]:
            run.add("error", "extension", target, f"Manifest problem (version={manifest.get('manifest_version')}, missing={missing}).", "extension/manifest.json")
        else:
            run.passed.append(target)
    except (OSError, ValueError, KeyError) as exc:
        run.add("error", "extension", target, f"Cannot read manifest: {type(exc).__name__}: {exc}", "extension/manifest.json")


def main() -> int:
    parser = argparse.ArgumentParser(description="SafeLink self-test and bug-report generator.")
    parser.add_argument("--offline", action="store_true", help="do not use the network for update/advisory checks")
    parser.add_argument("--no-live", action="store_true", help="skip live server probes")
    parser.add_argument("--no-pytest", action="store_true", help="skip the pytest suite")
    args = parser.parse_args()

    run = Run()
    started = time.time()
    steps: list[tuple[str, Callable[[], None]]] = []
    if not args.no_pytest:
        steps.append(("pytest", lambda: step_pytest(run)))
    steps.append(("triage engine", lambda: step_triage(run)))
    if not args.no_live:
        steps.append(("live endpoint probes", lambda: step_live(run)))
        steps.append(("phase 4: product routes, web app, security", lambda: step_phase4(run)))
    steps.append(("security & update checks", lambda: step_security(run, args.offline)))

    for name, fn in steps:
        print(f"== {name} ==")
        try:
            fn()
        except Exception as exc:  # the self-test must never crash silently
            run.add("error", "self_test", name, f"The step crashed: {type(exc).__name__}: {exc}", guess_root_cause(str(exc)))

    errors = [f for f in run.findings if f.severity == "error"]
    warnings = [f for f in run.findings if f.severity == "warning"]

    print("\n== result ==")
    for line in run.passed:
        print(f"  PASS  {line}")
    for f in run.findings:
        print(f"  {f.severity.upper():5} [{f.category}] {redact(f.target, run)} - {redact(f.summary, run)[:160]}")
    for s in run.skipped:
        print(f"  SKIP  {s}")

    if run.findings:
        write_report(run)
        print(f"\nbug_report.md written: {len(errors)} error(s), {len(warnings)} warning(s)  ->  {REPORT}")
    elif REPORT.exists():
        REPORT.unlink()
        print("\nAll checks passed cleanly - removed stale bug_report.md")
    else:
        print("\nAll checks passed cleanly.")
    print(f"Done in {time.time() - started:.1f}s")
    return 1 if errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
