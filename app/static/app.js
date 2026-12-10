"use strict";
// All log-derived text is attacker-controlled: it is ONLY inserted through esc()/textContent.
const $ = (id) => document.getElementById(id);
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({"&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"}[c]));
const COLORS = {Critical: "#ff4d6d", High: "#ff9f43", Medium: "#ffd166", Low: "#4cc9a0"};
let runId = null, alerts = [], charts = {}, sortKey = "score", sortDir = -1;
const STATUS = {new: "New", investigating: "Investigating", resolved: "Resolved", false_positive: "False positive"};
const TECH = {T1110: "Brute Force", T1087: "Account Discovery", T1078: "Valid Accounts", T1548: "Abuse Elevation Control",
  T1098: "Account Manipulation", T1136: "Create Account"};
let allAlerts = [];
const SORTS = {status: (a) => a.status, score: (a) => a.score, severity: (a) => a.score, rule: (a) => a.title, ip: (a) => a.ip || "", user: (a) => a.user || "",
  host: (a) => a.host, time: (a) => a.first_seen, count: (a) => a.count};

async function api(url, opts) {
  const r = await fetch(url, opts);
  if (!r.ok) {
    let m = r.statusText;
    try { m = (await r.json()).error || m; } catch (e) {}
    throw new Error(m);
  }
  return r.status === 204 ? null : r.json();
}
function toast(m) { const t = $("msg"); t.textContent = m; t.hidden = !m; }

async function loadRuns(select) {
  const runs = await api("/api/runs");
  const sel = $("runSelect");
  sel.innerHTML = "";
  runs.forEach((r) => {
    const o = document.createElement("option");
    o.value = r.id;
    o.textContent = `#${r.id} · ${r.filename} · ${r.created_at}`;
    sel.appendChild(o);
  });
  if (!runs.length) { $("empty").hidden = false; $("dash").hidden = true; return; }
  const id = select ?? runId ?? runs[0].id;
  sel.value = id;
  await openRun(+id);
}

async function openRun(id) {
  runId = id;
  const run = await api(`/api/runs/${id}`);
  $("empty").hidden = true; $("dash").hidden = false;
  renderKpis(run.summary);
  renderCharts(run.summary);
  const ruleSel = $("fRule");
  ruleSel.length = 1;
  Object.keys(run.summary.rules).forEach((r) => ruleSel.add(new Option(r, r)));
  allAlerts = await api(`/api/runs/${id}/alerts`);
  renderMitre(allAlerts);
  await renderIncidents();
  await refreshAlerts();
}

function renderMitre(list) {
  const c = {};
  list.forEach((a) => (c[a.mitre] = (c[a.mitre] || 0) + 1));
  $("mitre").innerHTML = Object.entries(c).sort((x, y) => y[1] - x[1]).map(([t, n]) =>
    `<span class="tech">${esc(t)} · ${esc(TECH[t] || "")} <b>${esc(n)}</b></span>`).join("");
}

async function renderIncidents() {
  const inc = await api(`/api/runs/${runId}/incidents`);
  $("icount").textContent = `(${inc.length})`;
  $("incidents").innerHTML = inc.map((i) => `<div class="inc">
    <div class="inchead"><span class="score s-${esc(i.severity)}">${esc(i.score)}</span>
      <b>#${esc(i.id)} ${esc(i.title)}</b><span class="muted small">${esc(i.alert_ids.length)} alert(s) · ${esc(i.first_seen)}</span></div>
    <div class="stages">${i.stages.map((s) => `<span class="stage">${esc(s)}</span>`).join('<span class="muted">→</span>')}</div>
    <p class="narr">${esc(i.narrative)}</p>
    <div class="tl">${i.timeline.map((t) => `<a class="tlrow" data-id="${esc(t.alert_id)}"><span class="dot s-${esc(t.severity)}"></span>
      <span class="muted">${esc(t.time.slice(11))}</span> ${esc(t.stage)} · ${esc(t.title)} <b class="t-${esc(t.severity)}">${esc(t.score)}</b></a>`).join("")}</div></div>`).join("")
    || '<p class="muted">No incidents.</p>';
}

function renderKpis(s) {
  const k = [["Log lines", s.total_lines], ["Parsed events", s.parsed_events], ["Alerts", s.alerts],
    ["Critical", s.severity.Critical], ["High", s.severity.High], ["Max risk score", s.max_score], ["Avg risk score", s.avg_score], ["ML-flagged IPs", s.ml_flagged ?? 0]];
  const cls = {"Critical": "t-Critical", "High": "t-High", "ML-flagged IPs": "t-ml"};
  $("kpis").innerHTML = k.map(([l, v]) => `<div class="kpi"><b class="${cls[l] || ""}">${esc(v)}</b><span>${esc(l)}</span></div>`).join("");
  $("attackers").innerHTML = s.top_attackers.length
    ? s.top_attackers.map((a) => `<div class="att"><span>${esc(a.ip)}</span><span class="muted">${esc(a.alerts)} alerts</span></div>`).join("")
    : '<p class="muted">No attacking IPs detected.</p>';
}

function chart(id, cfg) {
  if (typeof Chart === "undefined") { $(id).parentElement.innerHTML = '<p class="muted">Chart.js unavailable (offline?).</p>'; return; }
  charts[id]?.destroy();
  charts[id] = new Chart($(id), cfg);
}
function renderCharts(s) {
  if (typeof Chart !== "undefined") { Chart.defaults.color = "#8b96bd"; Chart.defaults.borderColor = "#27325a"; }
  const sevs = Object.keys(s.severity);
  chart("cSev", {type: "doughnut", data: {labels: sevs, datasets: [{data: sevs.map((k) => s.severity[k]), backgroundColor: sevs.map((k) => COLORS[k]), borderWidth: 0}]},
    options: {maintainAspectRatio: false, cutout: "62%"}});
  chart("cRule", {type: "bar", data: {labels: Object.keys(s.rules), datasets: [{data: Object.values(s.rules), backgroundColor: "#5b8cff"}]},
    options: {indexAxis: "y", maintainAspectRatio: false, plugins: {legend: {display: false}}, scales: {x: {ticks: {precision: 0}}}}});
  chart("cTime", {type: "line", data: {labels: s.timeline.map((t) => t.t), datasets: [
    {label: "Failed logins", data: s.timeline.map((t) => t.failed), borderColor: "#ff4d6d", backgroundColor: "#ff4d6d33", fill: true, tension: .3},
    {label: "Successful logins", data: s.timeline.map((t) => t.success), borderColor: "#4cc9a0", tension: .3}]},
    options: {maintainAspectRatio: false, scales: {y: {beginAtZero: true, ticks: {precision: 0}}}}});
}

async function refreshAlerts() {
  const p = new URLSearchParams();
  [["severity", "fSev"], ["rule", "fRule"], ["q", "q"]].forEach(([k, id]) => { if ($(id).value) p.set(k, $(id).value); });
  alerts = await api(`/api/runs/${runId}/alerts?${p}`);
  const f = SORTS[sortKey];
  alerts.sort((a, b) => (f(a) > f(b) ? 1 : f(a) < f(b) ? -1 : 0) * sortDir);
  document.querySelectorAll("#tbl th").forEach((th) => th.classList.toggle("sorted", th.dataset.k === sortKey));
  document.querySelectorAll(".chip").forEach((c) => c.classList.toggle("on", c.dataset.s === $("fSev").value));
  $("count").textContent = `(${alerts.length})`;
  if ($("fStatus").value) alerts = alerts.filter((a) => a.status === $("fStatus").value);
  $("count").textContent = `(${alerts.length})`;
  $("csv").href = `/api/runs/${runId}/export.csv?${p}`;
  $("report").href = `/api/runs/${runId}/report`;
  $("tbl").tBodies[0].innerHTML = alerts.map((a, i) => `<tr data-i="${i}">
    <td><span class="score s-${esc(a.severity)}">${esc(a.score)}</span><div class="mini"><i class="s-${esc(a.severity)}" style="width:${+a.score || 0}%"></i></div></td>
    <td class="sev t-${esc(a.severity)}">${esc(a.severity)}</td><td>${esc(a.title)}${a.ml_score ? ' <span class="ml">ML</span>' : ""}</td>
    <td>${esc(a.ip || "—")}</td><td>${esc(a.user || "—")}</td><td>${esc(a.host)}</td>
    <td>${esc(a.first_seen)}</td><td>${esc(a.count)}</td><td><span class="st st-${esc(a.status)}">${esc(STATUS[a.status])}</span></td></tr>`).join("") || '<tr><td colspan="9" class="muted">No alerts match.</td></tr>';
}

function openDrawer(a) {
  const bd = a.score_breakdown, max = 40;
  $("drawerBody").innerHTML = `
    <span class="pill s-${esc(a.severity)}">${esc(a.severity)} · ${esc(a.score)}/100</span>
    <span class="pill" style="background:#27325a;color:#e6ebff">MITRE ${esc(a.mitre)}</span>
    <h2>${esc(a.title)}</h2><p>${esc(a.details)}</p>
    <p class="muted">Host <b>${esc(a.host)}</b> · IP <b>${esc(a.ip || "—")}</b> · User <b>${esc(a.user || "—")}</b><br>
    ${esc(a.first_seen)} → ${esc(a.last_seen)} · ${esc(a.count)} event(s)</p>
    ${a.ml_score ? `<div class="mlbox"><b>Machine-learning signal</b><br>Isolation Forest anomaly score
      <b>${esc(a.ml_score)}</b> (0 = normal, 1 = most unusual among all source IPs).
      ${a.flags.includes("ml_only") ? "No detection rule matched this activity: it was found by the model only." : "It also matched a detection rule, so the model raised the risk score."}</div>` : ""}
    <h4>Why this score?</h4>
    ${Object.entries(bd).map(([k, v]) => `<div class="bar"><span>${esc(k.replace("_", " "))}</span><i style="width:${Math.max(2, v / max * 220)}px"></i><b>+${esc(v)}</b></div>`).join("")}
    <h4>Recommended response · <span class="t-${esc(a.severity)}">${esc(a.response.sla)}</span></h4>
    ${a.response.phases.map((p) => `<div class="phase"><b>${esc(p.phase)}</b><ul>${p.steps.map((s) => `<li>${esc(s)}</li>`).join("")}</ul></div>`).join("")}
    <h4>Analyst workflow</h4>
    <select id="stSel">${Object.entries(STATUS).map(([k, v]) => `<option value="${k}" ${k === a.status ? "selected" : ""}>${v}</option>`).join("")}</select>
    <textarea id="stNote" maxlength="1000" placeholder="Add an investigation note...">${esc(a.note)}</textarea>
    <button id="stSave" class="btn primary">Save</button> <span id="stMsg" class="muted small"></span>
    <h4>Evidence (raw log lines)</h4><pre class="ev">${esc(a.evidence.join("\n"))}</pre>`;
  $("drawer").hidden = false;
  $("stSave").onclick = () => guard(async () => {
    await api(`/api/alerts/${a.id}`, {method: "PATCH", headers: {"Content-Type": "application/json"},
      body: JSON.stringify({status: $("stSel").value, note: $("stNote").value})});
    $("stMsg").textContent = "Saved";
    await refreshAlerts();
    allAlerts = await api(`/api/runs/${runId}/alerts`);
  });
}

async function upload(file) {
  const fd = new FormData();
  fd.append("file", file);
  return api("/api/analyze", {method: "POST", body: fd});
}
async function guard(fn) {
  try { toast(""); await fn(); } catch (e) { toast("Error: " + e.message); }
}

$("fileInput").addEventListener("change", (e) => guard(async () => {
  const f = e.target.files[0]; if (!f) return;
  const {run_id} = await upload(f); e.target.value = "";
  runId = null; await loadRuns(run_id);
}));
$("sampleBtn").addEventListener("click", () => guard(async () => {
  const {run_id} = await api("/api/analyze-sample", {method: "POST"});
  await loadRuns(run_id);
}));
$("runSelect").addEventListener("change", (e) => guard(() => openRun(+e.target.value)));
$("incidents").addEventListener("click", (e) => {
  const r = e.target.closest(".tlrow"); const a = r && allAlerts.find((x) => x.id === +r.dataset.id); if (a) openDrawer(a);
});
["fSev", "fRule", "fStatus"].forEach((id) => $(id).addEventListener("change", () => guard(refreshAlerts)));
let t; $("q").addEventListener("input", () => { clearTimeout(t); t = setTimeout(() => guard(refreshAlerts), 250); });
$("tbl").tBodies[0].addEventListener("click", (e) => { const tr = e.target.closest("tr[data-i]"); if (tr) openDrawer(alerts[+tr.dataset.i]); });
document.querySelectorAll(".chip").forEach((c) => c.addEventListener("click", () => {
  $("fSev").value = $("fSev").value === c.dataset.s ? "" : c.dataset.s; guard(refreshAlerts);
}));
$("tbl").tHead.addEventListener("click", (e) => {
  const th = e.target.closest("th[data-k]"); if (!th) return;
  sortDir = sortKey === th.dataset.k ? -sortDir : (th.dataset.k === "score" || th.dataset.k === "severity" ? -1 : 1);
  sortKey = th.dataset.k; guard(refreshAlerts);
});
$("closeDrawer").addEventListener("click", () => ($("drawer").hidden = true));
document.addEventListener("keydown", (e) => { if (e.key === "Escape") $("drawer").hidden = true; });
guard(async () => {
  const cfg = await api("/api/config");
  if (cfg.demo) {
    document.querySelector("label.btn.primary").hidden = true;
    $("sampleBtn").textContent = "Run sample log (demo)";
    toast("Public demo: uploads and edits are disabled. Run the bundled sample log to explore.");
    $("msg").style.borderColor = "var(--acc)"; $("msg").style.background = "#1b2650";
  }
  await loadRuns();
});
