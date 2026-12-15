"""The operations dashboard (spec stage 2, Dashboard): one self-contained HTML page.

Served by the service itself at GET /dashboard with no token. Everything is inline: no
CDN, font, script or style is loaded from any other host. The page reads the fleet with
the ops token typed into it, through the same JSON API; before the first successful open
no summary or exposure element is visible, and a wrong token shows a visible error with
no fleet data beside it.
"""
from __future__ import annotations

DASHBOARD_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<link rel="icon" href="data:,">
<title>Exposure — operations dashboard</title>
<style>
:root {
  --bg: #f4f6fa; --panel: #ffffff; --ink: #1c2430; --muted: #5b6b7c;
  --line: #d9e0ea; --accent: #2456a6; --accent-ink: #ffffff;
  --bad: #b3261e; --bad-bg: #fdecea; --warn: #9a6700; --warn-bg: #fff8e1;
  --ok: #1b6e3c; --ok-bg: #e8f5ec; --chip: #eef2f8;
}
* { box-sizing: border-box; }
body {
  margin: 0; background: var(--bg); color: var(--ink);
  font-family: system-ui, -apple-system, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
  line-height: 1.45;
}
.wrap { max-width: 1080px; margin: 0 auto; padding: 20px 16px 48px; }
header h1 { font-size: 1.35rem; margin: 0 0 4px; }
header p { margin: 0 0 16px; color: var(--muted); font-size: .92rem; }
.panel {
  background: var(--panel); border: 1px solid var(--line); border-radius: 10px;
  padding: 16px; margin-bottom: 16px;
}
.controls { display: flex; flex-wrap: wrap; gap: 10px; align-items: center; }
.controls label { font-size: .85rem; color: var(--muted); }
.controls input[type="password"] {
  flex: 1 1 220px; min-width: 160px; padding: 8px 10px; font-size: .95rem;
  border: 1px solid var(--line); border-radius: 6px; background: #fff; color: var(--ink);
}
button {
  padding: 8px 16px; font-size: .92rem; border-radius: 6px; border: 1px solid var(--accent);
  background: var(--accent); color: var(--accent-ink); cursor: pointer;
}
button.secondary { background: #fff; color: var(--accent); }
button:disabled { opacity: .5; cursor: default; }
select {
  padding: 7px 8px; font-size: .9rem; border: 1px solid var(--line); border-radius: 6px;
  background: #fff; color: var(--ink);
}
.error {
  background: var(--bad-bg); border: 1px solid var(--bad); color: var(--bad);
  border-radius: 8px; padding: 10px 14px; margin-bottom: 16px; font-size: .95rem;
}
.cards { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 12px; }
.card { background: var(--chip); border-radius: 8px; padding: 12px 14px; }
.card .name { font-size: .78rem; color: var(--muted); text-transform: uppercase;
  letter-spacing: .04em; }
.card .value { font-size: 1.5rem; font-weight: 650; font-variant-numeric: tabular-nums; }
h2 { font-size: 1.02rem; margin: 0 0 10px; }
.rows { display: flex; flex-direction: column; gap: 8px; }
.row {
  display: grid; grid-template-columns: minmax(160px, 2fr) minmax(110px, 1.4fr)
    minmax(70px, .7fr) minmax(90px, .8fr);
  gap: 8px; align-items: center; background: var(--chip); border-radius: 8px;
  padding: 10px 12px; font-size: .92rem;
}
.row .ident { font-size: .78rem; color: var(--muted); grid-column: 1 / -1; }
.row .pkg { font-weight: 600; }
.row .ver { font-variant-numeric: tabular-nums; overflow-wrap: anywhere; }
.row .due { font-variant-numeric: tabular-nums; }
.state { justify-self: start; padding: 2px 10px; border-radius: 999px; font-size: .8rem;
  font-weight: 600; }
.state.exploited { background: var(--bad-bg); color: var(--bad); }
.state.overdue { background: var(--warn-bg); color: var(--warn); }
.state.open { background: var(--ok-bg); color: var(--ok); }
.empty { color: var(--muted); font-size: .92rem; }
.headrow { display: grid; grid-template-columns: minmax(160px, 2fr) minmax(110px, 1.4fr)
    minmax(70px, .7fr) minmax(90px, .8fr); gap: 8px; padding: 0 12px 6px;
  font-size: .75rem; color: var(--muted); text-transform: uppercase; letter-spacing: .04em; }
@media (max-width: 640px) {
  .row { grid-template-columns: 1fr 1fr; }
  .row .ident { grid-column: 1 / -1; }
  .headrow { display: none; }
  .row .pkg::before { content: "Package: "; color: var(--muted); font-weight: 400; }
  .row .ver::before { content: "Version: "; color: var(--muted); }
  .row .due::before { content: "Fix by: "; color: var(--muted); }
  .controls input[type="password"] { flex-basis: 100%; }
}
</style>
</head>
<body>
<div class="wrap">
<header>
  <h1>Exposure — operations dashboard</h1>
  <p>Open the fleet with the operations token. Nothing leaves this service.</p>
</header>

<div class="panel">
  <div class="controls">
    <label for="token-input">Ops token</label>
    <input id="token-input" data-testid="dashboard-token" type="password"
           autocomplete="off" spellcheck="false" placeholder="ops token">
    <button data-testid="dashboard-open" id="open-btn" type="button">Open</button>
    <button data-testid="dashboard-refresh" id="refresh-btn" type="button"
            class="secondary" disabled>Refresh</button>
    <label for="eco-select">Ecosystem</label>
    <select id="eco-select" data-testid="exposures-ecosystem">
      <option value="">Every ecosystem</option>
      <option value="plain">plain</option>
      <option value="wren">wren</option>
      <option value="heron">heron</option>
      <option value="crane">crane</option>
    </select>
  </div>
</div>

<div class="error" data-testid="dashboard-error" id="error-box" hidden></div>

<section class="panel" id="summary-panel" hidden>
  <h2>Fleet summary</h2>
  <div class="cards">
    <div class="card"><div class="name">Day</div>
      <div class="value" data-testid="summary-day"></div></div>
    <div class="card"><div class="name">Open exposures</div>
      <div class="value" data-testid="summary-open-exposures"></div></div>
    <div class="card"><div class="name">Overdue</div>
      <div class="value" data-testid="summary-overdue"></div></div>
    <div class="card"><div class="name">Exploited open</div>
      <div class="value" data-testid="summary-exploited-open"></div></div>
    <div class="card"><div class="name">Risk</div>
      <div class="value" data-testid="summary-risk"></div></div>
  </div>
</section>

<section class="panel" id="exposures-panel" hidden>
  <h2>Open exposures <span class="empty">(first 50)</span></h2>
  <div class="headrow"><span>Package</span><span>Version</span><span>Fix by</span>
    <span>State</span></div>
  <div class="rows" data-testid="exposures" id="exposure-rows"></div>
  <p class="empty" id="no-rows" hidden>No open exposures in this ecosystem.</p>
</section>
</div>

<script>
"use strict";
function tid(name) {
  return document.querySelector('[data-testid="' + name + '"]');
}
var opened = false;
var errorBox = tid("dashboard-error");
var summaryPanel = document.getElementById("summary-panel");
var exposuresPanel = document.getElementById("exposures-panel");
var rowsBox = tid("exposures");
var noRows = document.getElementById("no-rows");
var refreshBtn = tid("dashboard-refresh");

function showFleet(visible) {
  summaryPanel.hidden = !visible;
  exposuresPanel.hidden = !visible;
}
function showError(message) {
  errorBox.textContent = message;
  errorBox.hidden = false;
  showFleet(false);
  opened = false;
}
async function fetchJSON(path, token) {
  var response = await fetch(path, {headers: {"Authorization": "Bearer " + token}});
  var body = null;
  try { body = await response.json(); } catch (ignored) { /* non-JSON error body */ }
  if (!response.ok) {
    var detail = body && body.error && body.error.message ? body.error.message
      : "the service refused the request";
    throw new Error(detail + " (HTTP " + response.status + ")");
  }
  return body;
}
function renderSummary(summary) {
  tid("summary-day").textContent = String(summary.day);
  tid("summary-open-exposures").textContent = String(summary.open_exposures);
  tid("summary-overdue").textContent = String(summary.overdue);
  tid("summary-exploited-open").textContent = String(summary.exploited_open);
  tid("summary-risk").textContent = String(summary.risk);
}
function exposureRow(exposure) {
  var base = "exposure-" + exposure.deployment_id + "/" + exposure.advisory_id;
  var row = document.createElement("div");
  row.className = "row";
  row.setAttribute("data-testid", base);
  var ident = document.createElement("div");
  ident.className = "ident";
  ident.textContent = exposure.deployment_id + " / " + exposure.advisory_id;
  row.appendChild(ident);
  var pkg = document.createElement("span");
  pkg.className = "pkg";
  pkg.setAttribute("data-testid", base + "-package");
  pkg.textContent = exposure.ecosystem + " " + exposure.package;
  row.appendChild(pkg);
  var ver = document.createElement("span");
  ver.className = "ver";
  ver.setAttribute("data-testid", base + "-version");
  ver.textContent = exposure.version;
  row.appendChild(ver);
  var due = document.createElement("span");
  due.className = "due";
  due.setAttribute("data-testid", base + "-due");
  due.textContent = String(exposure.fix_by);
  row.appendChild(due);
  var state = document.createElement("span");
  var kind = exposure.exploited ? "exploited" : (exposure.overdue ? "overdue" : "open");
  state.className = "state " + kind;
  state.setAttribute("data-testid", base + "-state");
  state.textContent = kind;
  row.appendChild(state);
  return row;
}
function renderExposures(exposures) {
  rowsBox.replaceChildren.apply(rowsBox, exposures.map(exposureRow));
  noRows.hidden = exposures.length !== 0;
}
async function load() {
  var token = tid("dashboard-token").value.trim();
  var ecosystem = tid("exposures-ecosystem").value;
  var path = "/exposures?limit=50";
  if (ecosystem) { path += "&ecosystem=" + encodeURIComponent(ecosystem); }
  try {
    var summary = await fetchJSON("/summary", token);
    var listed = await fetchJSON(path, token);
    renderSummary(summary);
    renderExposures(listed.exposures);
    errorBox.hidden = true;
    showFleet(true);
    opened = true;
    refreshBtn.disabled = false;
  } catch (error) {
    showError("Could not read the fleet: " + error.message);
  }
}
tid("dashboard-open").addEventListener("click", load);
refreshBtn.addEventListener("click", function () { load(); });
tid("exposures-ecosystem").addEventListener("change", function () {
  if (opened) { load(); }
});
tid("dashboard-token").addEventListener("keydown", function (event) {
  if (event.key === "Enter") { load(); }
});
</script>
</body>
</html>
"""
