git --version
cd "C:\Users\sarth\OneDrive\Documents\SAFE LINK\safelink-phase4\safelink"(() => {
  "use strict";
  const $ = (id) => document.getElementById(id);
  const MAX_FILE = 5 * 1024 * 1024;
  const LEVEL_LABEL = { low: "Low risk", medium: "Medium risk", high: "High risk", critical: "Critical risk" };
  const SAMPLES = {
    kyc: "Dear SBI customer, your KYC has expired and your account will be blocked today. Update now at http://sbi-kyc-update.xyz/login or call 9876543210 immediately.",
    arrest: "This is an officer from CBI. A parcel booked in your name contains drugs and an arrest warrant is issued. Stay on this video call and do not tell anyone. Transfer the verification amount to clear your case.",
    parcel: "Your DHL parcel is held at customs. Pay the redelivery fee at hxxps://dhl-redeliver[.]top/pay or it will be returned.",
    ok: "Your OTP is 482913 for the transaction of Rs 250. Do not share this OTP with anyone. - HDFC Bank",
  };
  function el(tag, props, ...kids) {
    const node = document.createElement(tag);
    if (props) for (const [k, v] of Object.entries(props)) {
      if (v == null || v === false) continue;
      if (k === "class") node.className = v; else if (k === "text") node.textContent = v; else node.setAttribute(k, v === true ? "" : v);
    }
    for (const kid of kids.flat()) if (kid != null) node.append(kid.nodeType ? kid : document.createTextNode(String(kid)));
    return node;
  }
  const clear = (node) => { while (node.firstChild) node.removeChild(node.firstChild); return node; };
  const fmtBytes = (n) => n < 1024 ? `${n} B` : n < 1048576 ? `${(n / 1024).toFixed(1)} KB` : `${(n / 1048576).toFixed(2)} MB`;
  const root = document.documentElement;
  function labelTheme() {
    const next = root.dataset.theme === "light" ? "dark" : "light";
    $("theme-label").textContent = next === "light" ? "Light" : "Dark";
    $("theme-toggle").setAttribute("aria-label", `Switch to ${next} theme`);
  }
  $("theme-toggle").addEventListener("click", () => {
    root.dataset.theme = root.dataset.theme === "light" ? "dark" : "light";
    try { localStorage.setItem("safelink-theme", root.dataset.theme); } catch {}
    labelTheme();
  });
  labelTheme();
  function setPill(id, state, text) { const p = $(id); p.dataset.state = state; p.lastElementChild.textContent = text; }
  async function pingServer() {
    try {
      const r = await fetch("/health", { cache: "no-store" });
      if (!r.ok) throw new Error();
      setPill("pill-backend", "on", "Backend online");
      setPill("pill-retention", "on", "Zero-Retention Active (In-Memory Only)");
    } catch {
      setPill("pill-backend", "bad", "Server not responding");
      setPill("pill-retention", "off", "Zero-retention: waiting for server");
    }
  }
  function pingExtension() {
    const s = document.documentElement.dataset.safelinkExtension;
    if (s === "active") setPill("pill-extension", "on", "Extension protection: Active");
    else if (s === "paused") setPill("pill-extension", "warn", "Extension protection: Paused");
    else setPill("pill-extension", "off", "Extension: not detected");
  }
  pingServer(); pingExtension(); setInterval(pingServer, 15000); setInterval(pingExtension, 1500);
  const tabs = [...document.querySelectorAll(".tab")];
  function selectTab(mode, focus) {
    for (const t of tabs) {
      const on = t.dataset.mode === mode;
      t.setAttribute("aria-selected", String(on)); t.tabIndex = on ? 0 : -1;
      $("panel-" + t.dataset.mode).hidden = !on;
      if (on && focus) t.focus();
    }
  }
  tabs.forEach((t, i) => {
    t.addEventListener("click", () => selectTab(t.dataset.mode));
    t.addEventListener("keydown", (e) => {
      if (e.key !== "ArrowRight" && e.key !== "ArrowLeft") return;
      e.preventDefault();
      selectTab(tabs[(i + (e.key === "ArrowRight" ? 1 : tabs.length - 1)) % tabs.length].dataset.mode, true);
    });
  });
  let busy = false;
  function showError(msg) { const e = $("error"); e.textContent = msg; e.hidden = !msg; }
  function setBusy(on) {
    busy = on; $("busy").hidden = !on;
    document.querySelectorAll("button[type=submit], .sample").forEach((b) => { b.disabled = on; });
  }
  async function call(path, init) {
    if (busy) return null;
    showError(""); setBusy(true); $("verdict").hidden = true;
    try {
      const r = await fetch(path, { cache: "no-store", ...init });
      let body = null;
      try { body = await r.json(); } catch {}
      if (r.ok) return body;
      if (r.status === 429) showError(`Too many checks in a short time. Please wait ${r.headers.get("Retry-After") || "a few"} seconds and try again.`);
      else if (r.status === 401 || r.status === 403 || r.status === 503) showError("This SafeLink server is temporarily unavailable or restricted. Please try again shortly.");
      else if (r.status === 413) showError("That is too large to check (limit 5 MB for files).");
      else if (r.status === 422 || r.status === 400) {
        const d = body && body.detail;
        showError(typeof d === "string" && d !== "Invalid request." ? d : "That input could not be checked. Please check it and try again.");
      } else showError("Something went wrong while checking. Please try again.");
      return null;
    } catch { showError("Cannot reach the SafeLink server. Is it running? Start it with: python -m app"); return null; }
    finally { setBusy(false); }
  }
  const postJson = (path, obj) => call(path, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(obj) });
  function table(rows) {
    const t = el("table");
    for (const [k, v] of rows) if (v != null && v !== "" && !(Array.isArray(v) && !v.length))
      t.append(el("tr", null, el("th", { text: k }), el("td", { class: typeof v === "string" && /[\/.:]/.test(v) ? "mono" : "" }, Array.isArray(v) ? v.join(", ") : String(v))));
    return t;
  }
  function flagList(flags) {
    const ul = el("ul", { class: "flaglist" });
    for (const f of flags) ul.append(el("li", null, el("span", { class: "tag " + f.severity, text: f.severity }), el("span", null, f.message), el("span", { class: "pts", text: f.points ? `+${f.points}` : "" })));
    return ul;
  }
  function section(title, node) { return [el("h4", { text: title }), node]; }
  function renderVerdict(data, techNodes, extraNodes) {
    const t = data.triage, level = t.risk_level, v = $("verdict");
    v.dataset.level = level;
    $("v-badge").textContent = LEVEL_LABEL[level] || level;
    $("v-category").textContent = t.scam_category;
    $("v-score").textContent = `Risk score ${data.risk.risk_score}/100` + (t.source === "ai" ? " · wording refined by AI" : "");
    $("v-emergency").hidden = !(level === "high" || level === "critical");
    $("v-meter").style.width = `${Math.max(0, Math.min(100, data.risk.risk_score))}%`;
    $("v-summary").textContent = t.plain_summary;
    const ul = clear($("v-risks")), ol = clear($("v-actions"));
    t.potential_risks.forEach((r) => ul.append(el("li", { text: r })));
    t.recommended_actions.forEach((a) => ol.append(el("li", { text: a })));
    clear($("v-extra")).append(...extraNodes);
    clear($("v-tech-body")).append(...techNodes);
    $("v-tech").open = false;
    v.hidden = false;
    $("live").textContent = `${LEVEL_LABEL[level]}: ${t.scam_category}`;
    v.scrollIntoView({ behavior: matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth", block: "start" });
  }
  function linkTech(d) {
    const chain = d.redirect_chain || [];
    const nodes = [table([
      ["You entered", d.input_url], ["Checked address", d.normalized_url], ["Final address", d.final_url],
      ["Followed redirects", d.was_expanded ? "yes" : "no"],
      ["Website", d.domain && d.domain.host], ["Registered domain", d.domain && d.domain.registered_domain],
      ["Domain age", d.domain && d.domain.age_days != null ? `${d.domain.age_days} days` : null],
      ["Registrar", d.domain && d.domain.registrar],
      ["SSL valid", d.ssl && d.ssl.valid != null ? (d.ssl.valid ? "yes" : "no") : null],
      ["SSL issuer", d.ssl && d.ssl.issuer], ["SSL expires", d.ssl && d.ssl.not_after && d.ssl.not_after.slice(0, 10)],
      ["SSL problem", d.ssl && d.ssl.error],
    ])];
    if (chain.length) nodes.push(...section("Redirect chain", table(chain.map((h, i) => [`${i + 1}. ${h.status_code ?? "-"}`, h.url + (h.note ? ` (${h.note})` : "")]))));
    nodes.push(...section("Flags", flagList(d.risk.flags)));
    return nodes;
  }
  function mediaTech(d) {
    const f = d.forensics;
    const nodes = [table([
      ["File", d.filename], ["Size", fmtBytes(d.size_bytes)], ["SHA-256", d.sha256],
      ["Really is", f.detected_label], ["Named as", f.claimed_extension], ["Browser says", f.claimed_mime],
      ["Dimensions", f.image_width ? `${f.image_width} × ${f.image_height}` : null],
      ["Bytes after end of file", f.trailing_bytes || null], ["Entropy (0–8)", f.trailing_entropy], ["Hidden data looks like", f.trailing_kind],
      ["Links in hidden info", f.metadata_links], ["Inside archive", f.archive_entries], ["PDF features", f.pdf_features], ["Notes", f.notes],
    ])];
    if (d.qr_results.length) {
      const rows = d.qr_results.map((q, i) => [`QR ${i + 1} (${q.payload_type})`, `${q.triage ? q.triage.scam_category : ""} · ${q.risk.risk_level} · ${q.raw_payload.slice(0, 160)}`]);
      nodes.push(...section("QR codes found", table(rows)));
    }
    nodes.push(...section("Flags", flagList(d.risk.flags)));
    return nodes;
  }
  function highlighted(text, highlights) {
    const box = el("div", { class: "msg-text" });
    let pos = 0;
    for (const h of highlights) {
      if (h.start < pos || h.end > text.length || h.end <= h.start) continue;
      if (h.start > pos) box.append(text.slice(pos, h.start));
      box.append(el("mark", { class: h.kind, title: h.label }, text.slice(h.start, h.end)));
      pos = h.end;
    }
    box.append(text.slice(pos));
    return box;
  }
  function messageExtra(d, text) {
    const nodes = [el("div", null, highlighted(text, d.highlights),
      el("div", { class: "legend" }, el("span", null, "▮ Links found"), el("span", null, "▮ Scam wording")))];
    const found = el("div", { class: "found" });
    d.links.forEach((l) => found.append(el("div", { class: "row" },
      el("span", { class: "tag " + l.risk.risk_level, text: l.risk.risk_level }), el("span", { class: "mono", text: l.shown_as }),
      el("span", { class: "hint", text: l.scam_category || "" }))));
    d.tactics.forEach((x) => found.append(el("div", { class: "row" }, el("span", { class: "tag high", text: "tactic" }),
      el("strong", { text: x.label }), x.evidence ? el("span", { class: "hint", text: `“${x.evidence}”` }) : null)));
    if (found.children.length) nodes.push(el("div", null, el("h3", { class: "found-title", text: "What we found" }), found));
    else nodes.push(el("p", { class: "hint", text: "No links or scam wording were found in this text." }));
    return nodes;
  }
  function messageTech(d) {
    const nodes = [table([["Channel", d.channel], ["Characters", d.char_count], ["Phone numbers", d.phone_numbers]])];
    d.links.forEach((l) => nodes.push(...section("Link: " + l.shown_as.slice(0, 80), [flagList(l.risk.flags)][0])));
    nodes.push(...section("Combined flags", flagList(d.risk.flags)));
    return nodes;
  }
  async function checkLink(url) {
    const data = await postJson("/check/link", { url, expand: $("opt-expand").checked, check_whois: $("opt-whois").checked, check_ssl: $("opt-ssl").checked });
    if (data) renderVerdict(data, linkTech(data), []);
  }
  $("form-link").addEventListener("submit", (e) => { e.preventDefault(); const u = $("link-input").value.trim(); if (u) checkLink(u); });
  document.querySelectorAll("[data-example]").forEach((b) => b.addEventListener("click", () => { $("link-input").value = b.dataset.example; checkLink(b.dataset.example); }));
  const drop = $("drop"), picker = $("file-input");
  async function checkFile(file) {
    if (!file) return;
    if (file.size > MAX_FILE) { showError("That file is larger than 5 MB, which is the limit for checks."); return; }
    if (file.size === 0) { showError("That file is empty."); return; }
    $("file-name").textContent = file.name; $("file-meta").textContent = `${fmtBytes(file.size)} · ${file.type || "unknown type"}`;
    const thumb = $("file-thumb"); let blobUrl = null;
    if (/^image\/(png|jpeg|gif|webp|bmp)$/.test(file.type)) { blobUrl = URL.createObjectURL(file); thumb.src = blobUrl; thumb.hidden = false; }
    else { thumb.removeAttribute("src"); thumb.hidden = true; }
    $("file-card").hidden = false;
    const data = await call("/check/media", { method: "POST", body: file, headers: { "Content-Type": file.type || "application/octet-stream", "X-Filename": encodeURIComponent(file.name) } });
    if (blobUrl) setTimeout(() => URL.revokeObjectURL(blobUrl), 60000);
    if (data) renderVerdict(data, mediaTech(data), []);
  }
  drop.addEventListener("click", () => picker.click());
  drop.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); picker.click(); } });
  picker.addEventListener("change", () => { checkFile(picker.files[0]); picker.value = ""; });
  ["dragenter", "dragover"].forEach((n) => drop.addEventListener(n, (e) => { e.preventDefault(); drop.classList.add("over"); }));
  ["dragleave", "drop"].forEach((n) => drop.addEventListener(n, (e) => { e.preventDefault(); drop.classList.remove("over"); }));
  drop.addEventListener("drop", (e) => checkFile(e.dataTransfer.files[0]));
  window.addEventListener("dragover", (e) => e.preventDefault());
  window.addEventListener("drop", (e) => e.preventDefault());
  const msg = $("msg-input");
  msg.addEventListener("input", () => { $("msg-count").textContent = `${msg.value.length.toLocaleString("en-IN")} / 20,000`; });
  $("form-message").addEventListener("submit", async (e) => {
    e.preventDefault();
    const text = msg.value;
    if (text.trim().length < 3) { showError("Please paste some text to check."); return; }
    const data = await postJson("/check/message", { text, channel: $("msg-channel").value });
    if (data) renderVerdict(data, messageTech(data), messageExtra(data, text));
  });
  document.querySelectorAll("[data-sample]").forEach((b) => b.addEventListener("click", () => {
    msg.value = SAMPLES[b.dataset.sample]; msg.dispatchEvent(new Event("input"));
    $("msg-channel").value = b.dataset.sample === "arrest" ? "call" : "sms"; msg.focus();
  }));
  const DEMO_LINK = "http://onlinesbi.sbi.kyc-update.example.com@secure-login.example.com/verify-otp";
  const DEMO_SMS = "Dear consumer, your electricity power will be disconnected tonight at 9.30 pm because your previous month bill was not updated. Immediately contact our electricity officer at 9876543210 or pay at http://bill-update.example.com/pay";
  function demoApk() {
    const bytes = [], central = [];
    const u16 = (a, n) => a.push(n & 255, (n >> 8) & 255);
    const u32 = (a, n) => { u16(a, n & 65535); u16(a, n >>> 16); };
    const names = ["AndroidManifest.xml", "classes.dex"];
    for (const name of names) {
      const raw = [...name].map((c) => c.charCodeAt(0)), offset = bytes.length;
      u32(bytes, 0x04034b50); u16(bytes, 20); for (let i = 0; i < 4; i++) u16(bytes, 0);
      for (let i = 0; i < 3; i++) u32(bytes, 0);
      u16(bytes, raw.length); u16(bytes, 0); bytes.push(...raw);
      u32(central, 0x02014b50); u16(central, 20); u16(central, 20); for (let i = 0; i < 4; i++) u16(central, 0);
      for (let i = 0; i < 3; i++) u32(central, 0);
      u16(central, raw.length); for (let i = 0; i < 4; i++) u16(central, 0);
      u32(central, 0); u32(central, offset); central.push(...raw);
    }
    const start = bytes.length;
    bytes.push(...central);
    u32(bytes, 0x06054b50); u16(bytes, 0); u16(bytes, 0); u16(bytes, names.length); u16(bytes, names.length);
    u32(bytes, central.length); u32(bytes, start); u16(bytes, 0);
    return new File([new Uint8Array(bytes)], "Wedding_Invitation.pdf.apk", { type: "application/vnd.android.package-archive" });
  }
  $("sample-link").addEventListener("click", () => {
    selectTab("link");
    for (const id of ["opt-expand", "opt-whois", "opt-ssl"]) $(id).checked = false;
    $("link-input").value = DEMO_LINK; checkLink(DEMO_LINK);
  });
  $("sample-message").addEventListener("click", () => {
    selectTab("message");
    msg.value = DEMO_SMS; msg.dispatchEvent(new Event("input"));
    $("msg-channel").value = "sms"; $("form-message").requestSubmit();
  });
  $("sample-file").addEventListener("click", () => { selectTab("media"); checkFile(demoApk()); });
  function fromHash() {
    const m = /^#link=(.+)$/.exec(location.hash);
    if (!m) return;
    let url = "";
    try { url = decodeURIComponent(m[1]); } catch { return; }
    history.replaceState(null, "", location.pathname);
    selectTab("link"); $("link-input").value = url.slice(0, 2048);
    $("opt-expand").checked = false; checkLink(url);
  }
  fromHash();
})();
