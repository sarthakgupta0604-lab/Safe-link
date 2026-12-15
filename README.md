# SafeLink (Phase 4)

Check a link, a photo/file, or a suspicious message **before** you click, scan or pay. Everything is processed in memory and never stored.

## Quick start (Windows PowerShell or any shell)
    python -m venv .venv ; .venv\Scripts\activate        # Linux/macOS: source .venv/bin/activate
    python -m pip install -r requirements-dev.txt
    python -m playwright install chromium                 # only for the optional sandbox
    python -m pytest
    python scripts/self_test.py                           # add --offline to skip network checks
    python -m app                                         # serves on 127.0.0.1:8000 only

Then open **http://127.0.0.1:8000/** for the web app.

## Browser extension (Chrome / Edge)
1. Keep `python -m app` running.
2. Open `chrome://extensions` (Edge: `edge://extensions`) and turn on **Developer mode**.
3. Click **Load unpacked** and choose the `extension` folder.
4. Pin SafeLink; the badge shows SAFE / WARN / STOP. Details: `extension/README_EXTENSION.md`.

## Endpoints
| Route | Purpose |
|---|---|
| `GET /` | Web app (Link, Photo & File, Message checks) |
| `POST /check/link` | `{url, expand, check_whois, check_ssl}`; finds links hidden inside redirect/proxy links |
| `POST /check/media` | Upload as multipart `file`, or raw body with `X-Filename`; fake extensions, appended payloads, metadata scripts, QR/UPI |
| `POST /check/message` | `{text, channel}`; email, SMS, call/WhatsApp scripts |
| `GET /owner/status` | Owner only, header `X-Owner-Token` (503 not configured, 401 missing, 403 wrong) |
| `GET /health` | Liveness |
| `POST /api/scan/url`, `/api/scan/qr` | Backward-compatible aliases |

## Layout
    app/config.py      typed settings        app/security.py   headers, redaction, rate limit, origin guard, owner auth
    app/routes.py      HTTP routes           app/web.py        serves app/web/*
    app/analyzers/     url, media, message, qr analyzers      app/triage.py   plain-English verdicts
    app/forensics.py   domain/SSL/WHOIS/redirects              extension/      Manifest V3 extension

## Safety defaults
- Binds to 127.0.0.1. Public bind needs SAFELINK_ALLOW_PUBLIC_BIND=1 AND SAFELINK_API_KEY.
- No SAFELINK_API_KEY: only loopback clients may use the API; with SAFELINK_ENV=production it refuses (503).
- Zero retention: no database, no files, `Cache-Control: no-store`; logs mask query strings, tokens, PINs and OTPs.
- CORS allows only this app and `chrome-extension://` pages; foreign Origins and rebinding Host headers get 403.
- /docs exists only when SAFELINK_ENV=local. The sandbox route needs SAFELINK_SANDBOX_ENABLED=1.
- bug_report.md is git-ignored, never served, and deleted automatically when all checks pass.

If a scam already happened: call **1930** and report at **cybercrime.gov.in**.
See .env.example for every setting.
