"""security_updates.py - "stay updated" checks. Read-only; never installs or runs remote code.

What it does
* Python version: is this interpreter still supported?
* requirements.txt: is every dependency installed, and does the installed version satisfy the pin?
* pip: which direct dependencies have newer releases (``pip list --outdated``)?
* pip-audit (if installed): known vulnerabilities in installed packages.
* Optional advisory feed (SAFELINK_ADVISORY_SOURCE = https URL or local file) with your own
  "package X must be >= Y" rules - including for ``chromium``. The feed is parsed as JSON only.
* Browser engine: Playwright version, whether Chromium is installed, and (deep mode) its version.

Everything that needs the network degrades gracefully: offline / timeout -> the check is listed
under ``skipped`` instead of failing. Nothing here is exposed through the API.

Command line:   python -m app.security_updates [--offline] [--deep] [--json]

Advisory feed format (all fields except package/fixed_in optional):
    {"advisories": [{"package": "fastapi", "fixed_in": "0.115.5", "severity": "high",
                     "summary": "Why you should upgrade"}]}
"""
from __future__ import annotations

import argparse
import importlib.metadata as md
import importlib.util
import json
import os
import re
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

try:
    from packaging.requirements import InvalidRequirement, Requirement
    from packaging.version import InvalidVersion, Version
except ImportError:  # pragma: no cover - packaging ships with pip/pytest, but stay defensive
    Requirement = Version = None  # type: ignore[assignment]
    InvalidRequirement = InvalidVersion = Exception  # type: ignore[assignment,misc]

PROJECT_ROOT = Path(__file__).resolve().parent.parent
MIN_PYTHON = (3, 10)            # hard requirement of the project
WARN_PYTHON_BELOW = (3, 11)     # 3.10 stopped receiving security fixes in October 2026
ADVISORY_MAX_BYTES = 256 * 1024
DEFAULT_TIMEOUT = 20

Finding = dict[str, str]


def _finding(severity: str, category: str, target: str, summary: str) -> Finding:
    return {"severity": severity, "category": category, "target": target, "summary": summary}


def _canon(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _vkey(text: str):
    """Comparable version key (packaging if available, else numeric tuple)."""
    if Version is not None:
        try:
            return Version(text)
        except InvalidVersion:
            pass
    return tuple(int(n) for n in re.findall(r"\d+", text)[:4])


# --------------------------------------------------------------------------
# requirements.txt
# --------------------------------------------------------------------------
def read_requirements(path: Path = PROJECT_ROOT / "requirements.txt") -> list[tuple[str, str]]:
    """Return [(canonical_name, original_line_without_comments)] for each requirement."""
    out: list[tuple[str, str]] = []
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return out
    for raw in lines:
        line = raw.split("#", 1)[0].strip()
        if not line or line.startswith(("-", "http")):
            continue
        match = re.match(r"^([A-Za-z0-9][A-Za-z0-9._-]*)", line)
        if match:
            out.append((_canon(match.group(1)), line))
    return out


def installed_versions() -> dict[str, str]:
    versions: dict[str, str] = {}
    for dist in md.distributions():
        name = dist.metadata["Name"] if dist.metadata else None
        if name:
            versions[_canon(name)] = dist.version
    return versions


def check_requirements(installed: dict[str, str], reqs: list[tuple[str, str]]) -> tuple[list[dict], list[Finding]]:
    rows: list[dict] = []
    findings: list[Finding] = []
    for name, line in reqs:
        have = installed.get(name)
        row: dict[str, Any] = {"package": name, "requirement": line, "installed": have}
        if have is None:
            findings.append(_finding("error", "dependency", name,
                                     f"'{name}' is not installed. Run: pip install -r requirements.txt"))
        elif Requirement is not None:
            try:
                req = Requirement(line)
                if req.specifier and not req.specifier.contains(have, prereleases=True):
                    findings.append(_finding("error", "dependency", name,
                                             f"Installed {name} {have} does not satisfy '{line}'."))
            except (InvalidRequirement, InvalidVersion):
                pass
        rows.append(row)
    return rows, findings


# --------------------------------------------------------------------------
# Python version
# --------------------------------------------------------------------------
def check_python(version: tuple[int, int, int] | None = None) -> tuple[dict, list[Finding]]:
    v = version or sys.version_info[:3]
    info = {"version": ".".join(map(str, v)), "executable": "(hidden)"}
    findings: list[Finding] = []
    if v[:2] < MIN_PYTHON:
        findings.append(_finding("error", "python", "python",
                                 f"Python {info['version']} is older than the required {MIN_PYTHON[0]}.{MIN_PYTHON[1]}+."))
    elif v[:2] < WARN_PYTHON_BELOW:
        findings.append(_finding("warning", "python", "python",
                                 f"Python {info['version']} no longer receives security fixes (3.10 reached end of life in "
                                 "October 2026). Upgrade to 3.11 or newer."))
    return info, findings


# --------------------------------------------------------------------------
# Subprocess helpers (fixed argument lists, no shell, short timeouts)
# --------------------------------------------------------------------------
def _run(cmd: list[str], timeout: int) -> Optional[subprocess.CompletedProcess]:
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False,
                              stdin=subprocess.DEVNULL)
    except (subprocess.TimeoutExpired, OSError):
        return None


def check_outdated(direct: set[str], timeout: int) -> tuple[list[dict], Optional[str]]:
    """``pip list --outdated`` limited to direct dependencies. Returns (rows, skipped_reason)."""
    proc = _run([sys.executable, "-m", "pip", "list", "--outdated", "--format=json",
                 "--disable-pip-version-check"], timeout)
    if proc is None:
        return [], "pip outdated check timed out or pip is unavailable"
    if proc.returncode != 0:
        return [], "pip could not reach the package index (offline?)"
    try:
        data = json.loads(proc.stdout or "[]")
    except json.JSONDecodeError:
        return [], "pip returned unreadable output"
    rows = [{"package": _canon(d.get("name", "")), "installed": d.get("version"), "latest": d.get("latest_version")}
            for d in data if isinstance(d, dict) and _canon(d.get("name", "")) in direct]
    return rows, None


def check_pip_audit(timeout: int) -> tuple[list[dict], Optional[str]]:
    if importlib.util.find_spec("pip_audit") is None:
        return [], "pip-audit is not installed (pip install pip-audit)"
    proc = _run([sys.executable, "-m", "pip_audit", "--format", "json", "--progress-spinner", "off",
                 "--timeout", "15"], max(timeout, 60))
    if proc is None:
        return [], "pip-audit timed out"
    try:
        data = json.loads(proc.stdout or "{}")
    except json.JSONDecodeError:
        return [], "pip-audit could not complete (offline?)"
    vulns: list[dict] = []
    for dep in data.get("dependencies", []):
        for v in dep.get("vulns", []):
            vulns.append({"package": _canon(dep.get("name", "")), "installed": dep.get("version"),
                          "id": str(v.get("id", ""))[:40], "fix_versions": v.get("fix_versions", [])[:5]})
    return vulns[:50], None


# --------------------------------------------------------------------------
# Advisory feed (configurable, JSON only, https only)
# --------------------------------------------------------------------------
class _HttpsOnlyRedirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if urllib.parse.urlsplit(newurl).scheme != "https":
            raise urllib.error.URLError("redirect to non-https URL refused")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def load_advisories(source: Optional[str], timeout: int, offline: bool) -> tuple[list[dict], Optional[str]]:
    if not source:
        return [], None
    try:
        if re.match(r"^https?://", source, re.IGNORECASE):
            if not source.lower().startswith("https://"):
                return [], "advisory source must use https"
            if offline:
                return [], "advisory feed skipped (offline mode)"
            opener = urllib.request.build_opener(_HttpsOnlyRedirects)
            with opener.open(urllib.request.Request(source, headers={"User-Agent": "SafeLink-update-check"}),
                             timeout=timeout) as resp:
                raw = resp.read(ADVISORY_MAX_BYTES + 1)
        else:
            raw = Path(source).read_bytes()[:ADVISORY_MAX_BYTES + 1]
        if len(raw) > ADVISORY_MAX_BYTES:
            return [], "advisory feed is too large and was ignored"
        data = json.loads(raw.decode("utf-8"))
    except (OSError, urllib.error.URLError, ValueError, TimeoutError):
        return [], "advisory feed could not be loaded (offline, unreachable or not valid JSON)"

    clean: list[dict] = []
    for item in data.get("advisories", []) if isinstance(data, dict) else []:
        if isinstance(item, dict) and isinstance(item.get("package"), str) and isinstance(item.get("fixed_in"), str):
            clean.append({"package": _canon(item["package"]), "fixed_in": item["fixed_in"][:40],
                          "severity": str(item.get("severity", "medium")).lower()[:10],
                          "summary": str(item.get("summary", ""))[:200]})
    return clean[:200], None


def apply_advisories(advisories: list[dict], versions: dict[str, str]) -> list[Finding]:
    findings: list[Finding] = []
    for adv in advisories:
        have = versions.get(adv["package"])
        if have is None:
            continue
        try:
            behind = _vkey(have) < _vkey(adv["fixed_in"])
        except TypeError:
            continue
        if behind:
            sev = "error" if adv["severity"] in ("high", "critical") else "warning"
            findings.append(_finding(sev, "advisory", adv["package"],
                                     f"{adv['package']} {have} is older than the advised {adv['fixed_in']}. "
                                     f"{adv['summary']}".strip()))
    return findings


# --------------------------------------------------------------------------
# Browser engine
# --------------------------------------------------------------------------
def check_browser(deep: bool) -> tuple[dict, list[Finding], Optional[str]]:
    info: dict[str, Any] = {"playwright": None, "chromium_installed": None, "chromium_version": None}
    if importlib.util.find_spec("playwright") is None:
        return info, [], "playwright is not installed (only needed for the Phase 2 sandbox)"
    try:
        info["playwright"] = md.version("playwright")
    except md.PackageNotFoundError:
        pass
    try:
        from playwright.sync_api import sync_playwright
        with sync_playwright() as pw:
            exe = Path(pw.chromium.executable_path)
            info["chromium_installed"] = exe.exists()
            if deep and info["chromium_installed"]:
                browser = pw.chromium.launch(headless=True, env={"PATH": os.environ.get("PATH", "")})
                try:
                    info["chromium_version"] = browser.version
                finally:
                    browser.close()
    except Exception as exc:  # driver start-up problems must not crash the report
        return info, [], f"browser check could not run ({type(exc).__name__})"
    findings: list[Finding] = []
    if info["chromium_installed"] is False:
        findings.append(_finding("warning", "browser", "chromium",
                                 "Chromium is not installed, so the Phase 2 sandbox cannot run. "
                                 "Run: python -m playwright install chromium"))
    return info, findings, None


# --------------------------------------------------------------------------
# Orchestration
# --------------------------------------------------------------------------
def run_checks(*, offline: Optional[bool] = None, deep_browser: bool = False, timeout: int = DEFAULT_TIMEOUT,
               include_pip_audit: bool = True, requirements_path: Path = PROJECT_ROOT / "requirements.txt",
               advisory_source: Optional[str] = None) -> dict[str, Any]:
    """Run every check and return a JSON-serialisable report (never raises)."""
    if offline is None:
        offline = os.getenv("SAFELINK_OFFLINE", "").strip().lower() in {"1", "true", "yes"}
    if advisory_source is None:
        advisory_source = os.getenv("SAFELINK_ADVISORY_SOURCE", "").strip() or None

    findings: list[Finding] = []
    skipped: list[str] = []

    python_info, f = check_python()
    findings += f

    reqs = read_requirements(requirements_path)
    versions = installed_versions()
    req_rows, f = check_requirements(versions, reqs)
    findings += f

    outdated: list[dict] = []
    vulns: list[dict] = []
    if offline:
        skipped.append("pip outdated / pip-audit skipped (offline mode)")
    else:
        outdated, why = check_outdated({n for n, _ in reqs}, timeout)
        if why:
            skipped.append(why)
        for row in outdated:
            findings.append(_finding("warning", "outdated", row["package"],
                                     f"{row['package']} {row['installed']} has a newer release ({row['latest']})."))
        if include_pip_audit:
            vulns, why = check_pip_audit(timeout)
            if why:
                skipped.append(why)
            for v in vulns:
                fix = ", ".join(v["fix_versions"]) or "no fix released yet"
                findings.append(_finding("error", "vulnerability", v["package"],
                                         f"{v['package']} {v['installed']} has a known vulnerability {v['id']} (fixed in: {fix})."))

    advisories, why = load_advisories(advisory_source, timeout, offline)
    if why:
        skipped.append(why)
    findings += apply_advisories(advisories, versions)

    browser_info, f, why = check_browser(deep_browser)
    findings += f
    if why:
        skipped.append(why)
    chromium_version = browser_info.get("chromium_version")
    if chromium_version:
        findings += apply_advisories(advisories, {**versions, "chromium": chromium_version})

    return {
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "offline": offline,
        "python": python_info,
        "requirements": req_rows,
        "outdated": outdated,
        "vulnerabilities": vulns,
        "advisories_loaded": len(advisories),
        "browser": browser_info,
        "findings": findings,
        "skipped": skipped,
    }


def format_report(report: dict[str, Any]) -> str:
    lines = [f"SafeLink update check - {report['generated_at']}  (offline={report['offline']})",
             f"Python {report['python']['version']}"]
    b = report["browser"]
    if b.get("playwright"):
        lines.append(f"Playwright {b['playwright']}; Chromium installed={b['chromium_installed']}"
                     + (f"; version {b['chromium_version']}" if b.get("chromium_version") else ""))
    if not report["findings"]:
        lines.append("No issues found.")
    for f in report["findings"]:
        lines.append(f"[{f['severity'].upper()}] {f['category']}/{f['target']}: {f['summary']}")
    for s in report["skipped"]:
        lines.append(f"[skipped] {s}")
    return "\n".join(lines)


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Check Python/package/browser versions and advisories (read-only).")
    parser.add_argument("--offline", action="store_true", help="never touch the network")
    parser.add_argument("--deep", action="store_true", help="also launch Chromium to read its version")
    parser.add_argument("--json", action="store_true", help="print the raw JSON report")
    args = parser.parse_args(argv)
    report = run_checks(offline=True if args.offline else None, deep_browser=args.deep)
    print(json.dumps(report, indent=2) if args.json else format_report(report))
    return 1 if any(f["severity"] == "error" for f in report["findings"]) else 0


if __name__ == "__main__":
    raise SystemExit(main())
