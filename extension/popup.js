"use strict";
const BASE = "http://127.0.0.1:8000";
const $ = (id) => document.getElementById(id);
const LABEL = { low: "Safe", medium: "Warning", high: "Stop", critical: "Stop" };
let pageUrl = null;

function send(msg) {
  return new Promise((resolve) => chrome.runtime.sendMessage(msg, (r) => resolve(chrome.runtime.lastError ? null : r)));
}
function setCard(level, badge, title, text) {
  $("current").dataset.level = level;
  $("badge").textContent = badge; $("category").textContent = title; $("summary").textContent = text;
}
async function refresh() {
  const state = await send({ type: "popup-state" });
  const paused = !!(state && state.paused);
  $("auto").checked = !paused;
  $("auto-title").textContent = paused ? "Automatic protection is paused" : "Automatic protection is on";
  $("auto-sub").textContent = paused ? "Nothing is being checked until you turn it back on." : "Links, pages and downloads are checked in the background.";
  pageUrl = state && state.url;
  const cur = state && state.current;
  const offline = !!(cur && cur.offline);
  $("server").dataset.state = offline ? "off" : (cur && cur.verdict) || (cur && cur.skipped) ? "on" : "checking";
  $("server").textContent = offline ? "Server stopped" : (cur && (cur.verdict || cur.skipped)) ? "Server connected" : paused ? "Paused" : "Checking…";
  $("help").hidden = !offline;
  $("open-report").disabled = !pageUrl || !/^https?:/i.test(pageUrl);

  if (paused) setCard("none", "II", "Paused", "Turn protection back on to check this page.");
  else if (!cur) setCard("none", "–", "This page", "Open a website to see its verdict here.");
  else if (cur.skipped) setCard("none", "–", "Not checked", "Browser pages and your own computer are skipped.");
  else if (offline) setCard("none", "OFF", "Can't reach SafeLink", "Start the SafeLink server on this computer, then reopen this popup.");
  else if (cur.verdict) setCard(cur.verdict.level === "critical" ? "high" : cur.verdict.level, LABEL[cur.verdict.level] || "Checked", cur.verdict.category, cur.verdict.summary);
}
$("auto").addEventListener("change", async (e) => { await send({ type: "set-paused", paused: !e.target.checked }); refresh(); });
$("open-app").addEventListener("click", () => chrome.tabs.create({ url: BASE + "/" }));
$("open-report").addEventListener("click", () => { if (pageUrl) send({ type: "open-report", url: pageUrl }); });
refresh();
