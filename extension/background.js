/* SafeLink background service worker (Manifest V3).
   Watches tab navigations, links clicked on pages (via content.js) and downloads, and asks YOUR local SafeLink
   server (127.0.0.1:8000) for a verdict. Nothing is ever sent anywhere else. If the server is stopped the
   extension quietly shows "OFF" and does nothing. */
"use strict";

const BASE = "http://127.0.0.1:8000";
const CHECK_URL = BASE + "/check/link";
const CLEAN_TTL_MS = 5 * 60 * 1000;
const TIMEOUT_MS = 4000;
const MAX_URL = 2048;
const RISKY_EXT = /\.(apk|apks|xapk|exe|msi|bat|cmd|ps1|scr|jar|vbs|lnk|dll|pif|hta)(?:$|[?#])/i;
const BADGE = {
  safe: { text: "SAFE", color: "#16A34A" }, warn: { text: "WARN", color: "#D97706" }, stop: { text: "STOP", color: "#DC2626" },
  off: { text: "OFF", color: "#64748B" }, paused: { text: "II", color: "#64748B" }, none: { text: "", color: "#64748B" },
};
const inflight = new Map();

/* ---------- helpers ---------- */
function skippable(raw) {
  let u;
  try { u = new URL(raw); } catch { return true; }
  if (u.protocol !== "http:" && u.protocol !== "https:") return true;          // chrome://, edge://, about:, file:, blob:, data:
  const h = u.hostname.toLowerCase();
  if (h === "localhost" || h === "127.0.0.1" || h === "[::1]" || h === "0.0.0.0" || h.endsWith(".localhost")) return true;
  return raw.length > MAX_URL;
}
const levelClass = (level) => (level === "high" || level === "critical") ? "stop" : level === "medium" ? "warn" : "safe";
async function isPaused() { return !!(await chrome.storage.local.get("paused")).paused; }

async function setBadge(tabId, kind) {
  if (tabId == null || tabId < 0) return;
  const b = BADGE[kind] || BADGE.none;
  try {
    await chrome.action.setBadgeText({ tabId, text: b.text });
    await chrome.action.setBadgeBackgroundColor({ tabId, color: b.color });
  } catch { /* tab closed */ }
}

async function cacheGet(url) {
  const key = "v:" + url;
  const got = (await chrome.storage.session.get(key))[key];
  if (got && Date.now() - got.ts < CLEAN_TTL_MS) return got.verdict;
  return null;
}
async function cachePut(url, verdict) {
  if (verdict.level !== "low") return;                         // only clean verdicts are cached
  await chrome.storage.session.set({ ["v:" + url]: { ts: Date.now(), verdict } });
}

/* ---------- talking to the local server ---------- */
function toVerdict(data) {
  const t = data.triage || {};
  return {
    level: t.risk_level || data.risk.risk_level, score: data.risk.risk_score, category: t.scam_category || "",
    summary: t.plain_summary || "", risks: (t.potential_risks || []).slice(0, 3), actions: (t.recommended_actions || []).slice(0, 3),
  };
}

async function checkLink(url) {
  if (skippable(url)) return { skipped: true };
  const cached = await cacheGet(url);
  if (cached) return { verdict: cached };
  if (inflight.has(url)) return inflight.get(url);
  const job = (async () => {
    const ctl = new AbortController();
    const timer = setTimeout(() => ctl.abort(), TIMEOUT_MS);
    try {
      const r = await fetch(CHECK_URL, {
        method: "POST", signal: ctl.signal, cache: "no-store",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ url, expand: false, check_whois: false, check_ssl: false }),   // fast, passive check
      });
      if (!r.ok) return { offline: r.status >= 500 || r.status === 401 || r.status === 403 || r.status === 429, rejected: true };
      const verdict = toVerdict(await r.json());
      await cachePut(url, verdict);
      return { verdict };
    } catch { return { offline: true }; }
    finally { clearTimeout(timer); inflight.delete(url); }
  })();
  inflight.set(url, job);
  return job;
}

async function applyToTab(tabId, url) {
  if (await isPaused()) { await setBadge(tabId, "paused"); return { paused: true }; }
  const res = await checkLink(url);
  if (res.skipped) { await setBadge(tabId, "none"); }
  else if (res.offline) { await setBadge(tabId, "off"); }
  else if (res.verdict) { await setBadge(tabId, levelClass(res.verdict.level)); }
  await chrome.storage.session.set({ ["tab:" + tabId]: { url, ...res, ts: Date.now() } });
  return res;
}

/* ---------- tab navigations ---------- */
chrome.webNavigation.onCommitted.addListener((d) => {
  if (d.frameId !== 0) return;
  applyToTab(d.tabId, d.url);
});
chrome.tabs.onActivated.addListener(async ({ tabId }) => {
  if (await isPaused()) return setBadge(tabId, "paused");
  const saved = (await chrome.storage.session.get("tab:" + tabId))["tab:" + tabId];
  if (!saved || saved.skipped) return setBadge(tabId, "none");
  if (saved.offline) return setBadge(tabId, "off");
  if (saved.verdict) setBadge(tabId, levelClass(saved.verdict.level));
});
chrome.tabs.onRemoved.addListener((tabId) => chrome.storage.session.remove("tab:" + tabId));
chrome.storage.onChanged.addListener((changes, area) => {
  if (area === "local" && changes.paused) {
    chrome.tabs.query({}, (tabs) => tabs.forEach((t) => { if (changes.paused.newValue) setBadge(t.id, "paused"); else if (t.url) applyToTab(t.id, t.url); }));
  }
});

/* ---------- downloads ---------- */
function notify(id, title, message, buttons) {
  chrome.notifications.create(id, {
    type: "basic", iconUrl: "icons/icon128.png", title, message: message.slice(0, 280), priority: 2,
    buttons: buttons ? buttons.map((title) => ({ title })) : undefined, requireInteraction: !!buttons,
  });
}
chrome.downloads.onCreated.addListener(async (item) => {
  if (await isPaused()) return;
  const url = item.finalUrl || item.url || "";
  if (skippable(url)) return;
  const res = await checkLink(url);
  if (res.offline || res.skipped) return;
  const v = res.verdict;
  const risky = RISKY_EXT.test(item.filename || "") || RISKY_EXT.test(url);
  if (v && (v.level === "high" || v.level === "critical")) {
    try { await chrome.downloads.pause(item.id); } catch { /* already finished */ }
    await chrome.storage.session.set({ ["dl:" + item.id]: { url } });
    notify("dl:" + item.id, "SafeLink paused a risky download", `${v.category}. ${v.summary}`, ["Cancel download", "Resume anyway"]);
  } else if (risky || (v && v.level === "medium")) {
    notify("dlw:" + item.id, "Be careful with this download",
      risky ? "This is a program or app installer. Install apps only from the Play Store or App Store, never from a link."
            : `${v.category}. ${v.summary}`);
  }
});
chrome.notifications.onButtonClicked.addListener((id, index) => {
  if (!id.startsWith("dl:")) return;
  const downloadId = Number(id.slice(3));
  if (index === 0) chrome.downloads.cancel(downloadId); else chrome.downloads.resume(downloadId);
  chrome.notifications.clear(id);
});
chrome.notifications.onClicked.addListener(async (id) => {
  if (!id.startsWith("dl:")) return;
  const saved = (await chrome.storage.session.get(id))[id];
  if (saved) chrome.tabs.create({ url: `${BASE}/#link=${encodeURIComponent(saved.url)}` });
});

/* ---------- messages from content.js and the popup ---------- */
chrome.runtime.onMessage.addListener((msg, sender, reply) => {
  (async () => {
    switch (msg && msg.type) {
      case "page-verdict": {
        const tabId = sender.tab && sender.tab.id;
        const saved = tabId != null ? (await chrome.storage.session.get("tab:" + tabId))["tab:" + tabId] : null;
        return reply(saved && saved.url === msg.url ? saved : await applyToTab(tabId, msg.url));
      }
      case "check-link": return reply(await isPaused() ? { paused: true } : await checkLink(String(msg.url || "")));
      case "open-report": return reply(await chrome.tabs.create({ url: `${BASE}/#link=${encodeURIComponent(String(msg.url || "").slice(0, MAX_URL))}` }) && { ok: true });
      case "close-tab": if (sender.tab) chrome.tabs.remove(sender.tab.id); return reply({ ok: true });
      case "popup-state": {
        const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
        const paused = await isPaused();
        let current = null;
        if (tab && tab.url && !paused) current = (await chrome.storage.session.get("tab:" + tab.id))["tab:" + tab.id] || await applyToTab(tab.id, tab.url);
        return reply({ paused, current, url: tab && tab.url });
      }
      case "set-paused": await chrome.storage.local.set({ paused: !!msg.paused }); return reply({ ok: true });
      default: return reply({});
    }
  })().catch(() => reply({ offline: true }));
  return true;                                                  // keep the channel open for the async reply
});
