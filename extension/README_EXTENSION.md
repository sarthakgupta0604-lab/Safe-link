# SafeLink browser extension (Chrome & Edge, Manifest V3)

Automatic background protection that talks **only to your own SafeLink server on this computer** (`http://127.0.0.1:8000`).

## What it does
| Part | Behaviour |
|---|---|
| Toolbar badge | `SAFE` (green), `WARN` (amber), `STOP` (red), `OFF` (server stopped), `II` (paused) for the current tab |
| Page banner | On a page judged **high / critical**, an isolated Shadow-DOM banner shows the scam category, a plain-English summary and the main risks, with **Go Back Safely** and **Open Full Report** |
| Link protection | Links are checked when you hover, focus or touch them. If a flagged link is clicked (including in webmail) the click is stopped and a warning explains why |
| Downloads | Every download is checked; **high / critical** downloads are paused with a notification (Cancel / Resume anyway); program or app installers (`.apk .exe .msi ...`) get a caution |
| Popup | Pause / resume switch, verdict for the current tab, and a button that opens the SafeLink web app |

It checks passively (`expand: false`, no WHOIS, no TLS probe), caches **clean** verdicts for 5 minutes in `chrome.storage.session` (cleared when the browser closes), skips `chrome://`, `edge://`, `about:`, `file:` and `127.0.0.1` / `localhost` pages, and does nothing (badge `OFF`) while the server is stopped.

## Install (unpacked)
1. Start the server on this computer: `python -m app` (from the `safelink` folder). Keep it running.
2. Chrome: open `chrome://extensions`. Edge: open `edge://extensions`.
3. Turn on **Developer mode**.
4. Click **Load unpacked** and choose this `extension` folder (the one that contains `manifest.json`).
5. Pin the SafeLink icon, open any website, and check the badge. Open `http://127.0.0.1:8000/` - the header should now say **Extension protection: Active**.

## Privacy and safety
* Permissions: `storage`, `downloads`, `notifications`, `webNavigation`, `tabs`, and host access to `http://127.0.0.1:8000/*` only.
* The full URL of pages you visit is sent to **your local server**, never to the internet by this extension. Your server processes it in memory and does not store it. It makes no network request for these passive checks.
* The extension is allowed by the server's CORS rules (`chrome-extension://...` origins). If you protect the server with `SAFELINK_API_KEY`, the extension will show `OFF` because it does not hold your key: use the local default (no key, loopback only) for the extension.
* If you run the server on another port, change `BASE` in `background.js`, `content.js`, `popup.js` and `host_permissions` in `manifest.json`.

## Known limits
* A flagged link is intercepted only after it has been hovered / focused / touched (its verdict is fetched then). A link clicked before the check returns is not blocked, but the destination page still shows the banner.
* Chrome gives extensions no way to block a navigation without declarative rules, so SafeLink warns rather than hard-blocks.
* Detection is an automated aid, not a guarantee.
