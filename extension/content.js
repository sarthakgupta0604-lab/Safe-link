/* SafeLink content script.
   * On pages flagged high/critical: shows a safety banner inside an isolated (closed) Shadow DOM.
   * On links: checks a link when you hover / focus / touch it, and if it is flagged, intercepts the click and
     explains why before the page changes. (First-ever click on a link you never pointed at is not intercepted;
     the destination page still gets the banner.)
   * On the SafeLink web app itself: only sets a marker so the app can show "Extension protection: Active". */
(() => {
  "use strict";
  if (window.top !== window) return;
  const APP_ORIGINS = ["http://127.0.0.1:8000", "http://localhost:8000"];
  const MAX_PREFETCH = 40;
  const send = (msg) => new Promise((resolve) => {
    try { chrome.runtime.sendMessage(msg, (r) => resolve(chrome.runtime.lastError ? null : r)); } catch { resolve(null); }
  });
  const isFlagged = (v) => v && (v.level === "high" || v.level === "critical");

  /* ---- SafeLink app page: just publish extension status ---- */
  if (APP_ORIGINS.includes(location.origin)) {
    const publish = async () => {
      const { paused } = await chrome.storage.local.get("paused");
      document.documentElement.dataset.safelinkExtension = paused ? "paused" : "active";
    };
    publish();
    chrome.storage.onChanged.addListener(publish);
    return;
  }
  if (location.protocol !== "http:" && location.protocol !== "https:") return;

  /* ---- shared Shadow DOM UI ---- */
  const CSS = `
    :host { all: initial; }
    * { box-sizing: border-box; font-family: system-ui, -apple-system, "Segoe UI", Roboto, sans-serif; }
    .bar { position: fixed; inset: 0 0 auto 0; z-index: 2147483647; background: #FEF2F2; color: #7F1D1D; border-bottom: 4px solid #DC2626;
           padding: 14px 20px; box-shadow: 0 6px 24px rgba(0,0,0,.25); display: flex; gap: 16px; align-items: flex-start; }
    .mark { flex: none; width: 36px; height: 36px; }
    .body { flex: 1; min-width: 0; font-size: 15px; line-height: 1.45; }
    .tag { display: inline-block; background: #DC2626; color: #fff; font-weight: 700; font-size: 12px; letter-spacing: .05em; text-transform: uppercase; padding: 2px 8px; border-radius: 5px; margin-right: 8px; }
    h1 { display: inline; font-size: 16px; margin: 0; color: #7F1D1D; }
    p { margin: 6px 0 0; color: #450A0A; } ul { margin: 6px 0 0; padding-left: 20px; color: #450A0A; font-size: 14px; }
    .help { margin-top: 8px; font-size: 13px; }
    .btns { display: flex; gap: 8px; flex-wrap: wrap; margin-top: 10px; }
    button { font: 600 14px system-ui, sans-serif; padding: 9px 14px; border-radius: 8px; cursor: pointer; border: 1px solid #FCA5A5; background: #fff; color: #7F1D1D; }
    button.primary { background: #0F766E; border-color: #0F766E; color: #fff; }
    button.danger { background: #DC2626; border-color: #DC2626; color: #fff; }
    .x { background: transparent; border: 0; font-size: 22px; line-height: 1; padding: 4px 8px; color: #7F1D1D; }
    .veil { position: fixed; inset: 0; z-index: 2147483647; background: rgba(15,23,42,.55); display: grid; place-items: center; padding: 16px; }
    .card { background: #fff; color: #0F172A; border-radius: 14px; max-width: 520px; width: 100%; padding: 22px; border-top: 6px solid #DC2626; box-shadow: 0 20px 60px rgba(0,0,0,.4); }
    .card h1 { display: block; color: #0F172A; margin-bottom: 8px; } .card p, .card ul { color: #334155; }
    .url { font: 12px ui-monospace, Menlo, Consolas, monospace; color: #64748B; word-break: break-all; margin-top: 8px; }`;
  const LOGO = "data:image/svg+xml;utf8," + encodeURIComponent('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><rect width="64" height="64" rx="15" fill="#DC2626"/><path d="M32 10 49 16.5v14.2c0 10.6-7.1 19.2-17 23.3-9.9-4.1-17-12.7-17-23.3V16.5L32 10Z" fill="#fff"/><path d="M32 22v14M32 42v2" stroke="#DC2626" stroke-width="5.5" stroke-linecap="round"/></svg>');

  function el(tag, props, ...kids) {
    const n = document.createElement(tag);
    if (props) for (const [k, v] of Object.entries(props)) { if (k === "class") n.className = v; else if (k === "text") n.textContent = v; else n.setAttribute(k, v); }
    for (const k of kids.flat()) if (k != null) n.append(k.nodeType ? k : document.createTextNode(String(k)));
    return n;
  }
  function mountShadow() {
    const host = document.createElement("safelink-guard");
    const root = host.attachShadow({ mode: "closed" });           // the page's scripts cannot reach inside
    try { const sheet = new CSSStyleSheet(); sheet.replaceSync(CSS); root.adoptedStyleSheets = [sheet]; }
    catch { root.append(el("style", { text: CSS })); }
    (document.documentElement || document.body).append(host);
    return { host, root };
  }
  const listText = (items) => el("ul", null, (items || []).map((t) => el("li", { text: t })));

  /* ---- page banner ---- */
  let bannerHost = null;
  function showBanner(v, url) {
    if (bannerHost || document.getElementById("__safelink_none")) return;
    const { host, root } = mountShadow();
    bannerHost = host;
    const close = () => { host.remove(); bannerHost = null; };
    root.append(el("div", { class: "bar", role: "alert" },
      el("img", { class: "mark", src: LOGO, alt: "" }),
      el("div", { class: "body" },
        el("div", null, el("span", { class: "tag", text: v.level }), el("h1", { text: v.category || "This page looks unsafe" })),
        el("p", { text: v.summary }), listText(v.risks),
        el("div", { class: "help", text: "If you already paid or shared a PIN/OTP: call your bank, then report on 1930 or cybercrime.gov.in." }),
        el("div", { class: "btns" },
          Object.assign(el("button", { class: "danger", type: "button", text: "Go Back Safely" }), { onclick: async () => { if (history.length > 1) history.back(); else await send({ type: "close-tab" }); setTimeout(() => { if (bannerHost) send({ type: "close-tab" }); }, 800); } }),
          Object.assign(el("button", { class: "primary", type: "button", text: "Open Full Report" }), { onclick: () => send({ type: "open-report", url }) }),
          Object.assign(el("button", { type: "button", text: "I understand the risk" }), { onclick: close }))),
      Object.assign(el("button", { class: "x", type: "button", "aria-label": "Dismiss", text: "×" }), { onclick: close })));
  }

  /* ---- link interception ---- */
  const verdicts = new Map();      // href -> verdict (flagged or clean)
  const pending = new Set();
  const allowed = new Set();       // hrefs the user chose to open anyway
  function anchorOf(e) {
    const path = e.composedPath ? e.composedPath() : [e.target];
    for (const n of path) if (n instanceof HTMLAnchorElement && n.href) return n;
    return null;
  }
  async function prefetch(a) {
    const href = a.href;
    if (!/^https?:/i.test(href) || verdicts.has(href) || pending.has(href) || pending.size + verdicts.size > MAX_PREFETCH) return;
    if (new URL(href).origin === location.origin) return;
    pending.add(href);
    const res = await send({ type: "check-link", url: href });
    pending.delete(href);
    if (res && res.verdict) verdicts.set(href, res.verdict);
  }
  for (const evt of ["pointerover", "focusin", "touchstart"])
    document.addEventListener(evt, (e) => { const a = anchorOf(e); if (a) prefetch(a); }, { capture: true, passive: true });

  function warnAboutLink(a, v) {
    const { host, root } = mountShadow();
    const close = () => host.remove();
    root.append(el("div", { class: "veil", role: "alertdialog" }, el("div", { class: "card" },
      el("div", null, el("span", { class: "tag", text: v.level }), el("h1", { text: v.category || "This link looks unsafe" })),
      el("p", { text: v.summary }), listText(v.risks),
      el("div", { class: "url", text: a.href.slice(0, 300) }),
      el("div", { class: "btns" },
        Object.assign(el("button", { class: "primary", type: "button", text: "Stay safe" }), { onclick: close }),
        Object.assign(el("button", { type: "button", text: "Open Full Report" }), { onclick: () => send({ type: "open-report", url: a.href }) }),
        Object.assign(el("button", { type: "button", text: "Open anyway" }), { onclick: () => { allowed.add(a.href); close(); window.open(a.href, "_blank", "noopener,noreferrer"); } })))));
  }
  function onClick(e) {
    const a = anchorOf(e);
    if (!a || allowed.has(a.href)) return;
    const v = verdicts.get(a.href);
    if (!isFlagged(v)) return;
    e.preventDefault(); e.stopImmediatePropagation();
    warnAboutLink(a, v);
  }
  document.addEventListener("click", onClick, true);
  document.addEventListener("auxclick", onClick, true);

  /* ---- ask for this page's verdict ---- */
  send({ type: "page-verdict", url: location.href }).then((res) => {
    if (res && isFlagged(res.verdict)) showBanner(res.verdict, location.href);
  });
})();
