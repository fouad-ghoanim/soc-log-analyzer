"use strict";
// Every log-derived string is attacker-controlled: it only enters the DOM through esc().
const $ = (s, r = document) => r.querySelector(s);
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({"&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"}[c]));
const STATUS = {new: "New", investigating: "Investigating", resolved: "Resolved", false_positive: "False positive"};
const TECH = {T1110: "Brute Force", T1087: "Account Discovery", T1078: "Valid Accounts", T1548: "Abuse Elevation Control",
  T1098: "Account Manipulation", T1136: "Create Account"};
const TACTIC = {T1110: "Credential Access", T1087: "Discovery", T1078: "Initial Access", T1548: "Privilege Escalation",
  T1098: "Persistence", T1136: "Persistence"};
const TACTIC_ORDER = ["Initial Access", "Credential Access", "Discovery", "Privilege Escalation", "Persistence"];
const SEVS = ["Critical", "High", "Medium", "Low"];
const PAGES = {
  dashboard: ["Dashboard", "Security posture of the selected analysis"],
  alerts: ["Alerts", "Scored security events, triage and response"],
  incidents: ["Incidents", "Related alerts merged into one attack story"],
  runs: ["Analyses", "Upload logs and revisit previous runs"],
  rules: ["Detection rules", "Transparent rules plus the ML anomaly layer"],
  mitre: ["MITRE ATT&CK coverage", "Techniques detected in this analysis"],
  live: ["Live attack", "Watch the pipeline react while an attack is happening"],
  eval: ["Evaluation", "Detection quality measured on labelled simulated logs"],
};
const S = {cfg: {demo: false}, runs: [], run: null, alerts: [], incidents: [], rules: [],
  sev: "", st: "", rule: "", q: "", sort: "score", sel: null, tab: "story"};
const charts = {};
const css = (n) => getComputedStyle(document.documentElement).getPropertyValue(n).trim();
const sevColor = (s) => `var(--${{Critical: "crit", High: "high", Medium: "med", Low: "low"}[s] || "low"})`;
const kpi = ([label, value, kind, sev]) => {
  const tag = sev === undefined ? "div" : "a";
  return `<${tag} class="kpi ${kind ? "k-" + kind : ""}" ${sev === undefined ? "" : `href="#/alerts" data-sev="${esc(sev)}"`}><span>${esc(label)}</span><b>${esc(value)}</b></${tag}>`;
};
const centerText = {id: "centerText", afterDraw(c) {
  const p = c.getDatasetMeta(0).data[0];
  if (!p) return;
  const x = c.ctx;
  x.save(); x.textAlign = "center"; x.textBaseline = "middle";
  x.fillStyle = css("--tx"); x.font = "700 28px Segoe UI, sans-serif";
  x.fillText(c.data.datasets[0].data.reduce((a, b) => a + b, 0), p.x, p.y - 8);
  x.fillStyle = css("--mut"); x.font = "12px Segoe UI, sans-serif";
  x.fillText("alerts", p.x, p.y + 16);
  x.restore();
}};

async function api(url, opts) {
  const r = await fetch(url, opts);
  if (r.status === 401) { location.href = "/login"; throw new Error("Sign in required."); }
  if (!r.ok) {
    let m = r.statusText;
    try { m = (await r.json()).error || m; } catch (e) {}
    throw new Error(m);
  }
  return r.status === 204 ? null : r.json();
}
function toast(m, info) { const t = $("#toast"); t.textContent = m; t.hidden = !m; t.classList.toggle("info", !!info); }
async function guard(fn) { try { if (!S.cfg.demo) toast(""); await fn(); } catch (e) { toast("Error: " + e.message); } }
const sevB = (s) => `<span class="b sev-${esc(s)}">${esc(s)}</span>`;
const stB = (s) => `<span class="b st-${esc(s)}">${esc(STATUS[s] || s)}</span>`;
const short = (t) => esc(String(t).slice(5, 16));

/* ---------------- data ---------------- */
async function loadRuns(pick) {
  S.runs = await api("/api/runs");
  const sel = $("#runSel");
  sel.innerHTML = S.runs.map((r) => `<option value="${esc(r.id)}">#${esc(r.id)} · ${esc(r.filename)} · ${esc(r.created_at)}</option>`).join("");
  if (!S.runs.length) { S.run = null; S.alerts = []; S.incidents = []; $("#nAlerts").textContent = ""; $("#nInc").textContent = ""; return route(); }
  const id = pick ?? S.run?.id ?? S.runs[0].id;
  sel.value = id;
  await openRun(+id);
}
async function openRun(id) {
  S.run = await api(`/api/runs/${id}`);
  [S.alerts, S.incidents] = await Promise.all([api(`/api/runs/${id}/alerts`), api(`/api/runs/${id}/incidents`)]);
  S.sel = null;
  $("#nAlerts").textContent = S.alerts.length;
  $("#nInc").textContent = S.incidents.length;
  route();
}
const unresolved = (a) => a.status === "new" || a.status === "investigating";

/* ---------------- routing ---------------- */
function route() {
  const r = (location.hash.replace(/^#\//, "") || "dashboard");
  const page = PAGES[r] ? r : "dashboard";
  document.querySelectorAll("nav a").forEach((a) => a.classList.toggle("on", a.dataset.r === page));
  $("#pageTitle").textContent = PAGES[page][0];
  $("#pageSub").textContent = PAGES[page][1];
  $("#side").classList.remove("open");
  $("#view").onclick = null;
  stopLive();
  Object.values(charts).forEach((c) => c.destroy());
  for (const k in charts) delete charts[k];
  const needsRun = !["runs", "rules", "live", "eval"].includes(page);
  if (needsRun && !S.run) return ($("#view").innerHTML = emptyState());
  ({dashboard: vDashboard, alerts: vAlerts, incidents: vIncidents, runs: vRuns, rules: vRules, mitre: vMitre, live: vLive, eval: vEval})[page]();
}
function emptyState() {
  return `<div class="empty"><h2>No analysis yet</h2><p>Run the bundled simulated log${S.cfg.demo ? "" : " or upload a Linux <code>auth.log</code>"} to see the full pipeline:<br>
  Parse &rarr; Detect &rarr; ML anomaly &rarr; Risk score &rarr; Response suggestions.</p></div>`;
}
function chart(id, cfg) {
  const el = $("#" + id);
  if (!el) return;
  if (typeof Chart === "undefined") { el.parentElement.innerHTML = '<p class="muted">Chart.js unavailable (offline?).</p>'; return; }
  Chart.defaults.color = css("--mut"); Chart.defaults.borderColor = css("--line");
  charts[id] = new Chart(el, cfg);
}

/* ---------------- dashboard ---------------- */
function vDashboard() {
  const s = S.run.summary;
  const kp = [["Critical", s.severity.Critical, "crit", "Critical"], ["High", s.severity.High, "high", "High"], ["Alerts", s.alerts, "acc", ""],
    ["ML-flagged IPs", s.ml_flagged ?? 0, "ml"], ["Incidents", S.incidents.length], ["Max risk score", s.max_score], ["Log lines", s.total_lines], ["Parsed events", s.parsed_events]];
  const ml = S.alerts.filter((a) => a.ml_score).sort((a, b) => b.ml_score - a.ml_score);
  const seen = new Set();
  const mlRows = ml.filter((a) => !seen.has(a.ip) && seen.add(a.ip));
  $("#view").innerHTML = `
  <div class="kpis">${kp.map(kpi).join("")}</div>
  <div class="grid3">
    <div class="card"><h3>Alerts by severity</h3><div class="chartbox"><canvas id="cSev"></canvas></div></div>
    <div class="card"><h3>Alerts by detection</h3><div class="chartbox"><canvas id="cRule"></canvas></div></div>
    <div class="card"><h3>Top attacking IPs</h3>${s.top_attackers.map((a) => `<a class="row" href="#/alerts" data-q="${esc(a.ip)}"><span class="mono">${esc(a.ip)}</span><span class="muted">${esc(a.alerts)} alerts &rarr;</span></a>`).join("") || '<p class="muted">None detected.</p>'}</div>
  </div>
  <div class="grid2">
    <div class="card"><h3>Login activity per hour</h3><div class="chartbox tall"><canvas id="cTime"></canvas></div></div>
    <div class="card"><h3>ML anomaly detection (Isolation Forest)</h3>
      ${mlRows.map((a) => `<div class="row"><span><span class="mono">${esc(a.ip)}</span> ${a.flags.includes("ml_only") ? '<span class="b ml">no rule matched</span>' : ""}</span>
        <span class="bar"><i style="width:${Math.round(a.ml_score * 100)}%"></i></span><span class="mono c-ml">${esc(a.ml_score)}</span></div>`).join("") || '<p class="muted">No anomalous sources found.</p>'}
      <p class="muted small" style="margin:10px 0 0">Score 0 to 1: how easy it was to isolate this IP from all others.</p></div>
  </div>`;
  chart("cSev", {type: "doughnut", data: {labels: SEVS, datasets: [{data: SEVS.map((k) => s.severity[k]), backgroundColor: ["--crit", "--high", "--med", "--low"].map(css), borderColor: css("--panel"), borderWidth: 2}]},
    options: {maintainAspectRatio: false, cutout: "68%", plugins: {legend: {position: "bottom", labels: {boxWidth: 10, boxHeight: 10}}}}, plugins: [centerText]});
  chart("cRule", {type: "bar", data: {labels: Object.keys(s.rules).map((t) => (t.length > 26 ? t.slice(0, 25) + "\u2026" : t)), datasets: [{data: Object.values(s.rules), backgroundColor: css("--acc"), borderRadius: 4, maxBarThickness: 16}]},
    options: {indexAxis: "y", maintainAspectRatio: false, plugins: {legend: {display: false}}, scales: {x: {ticks: {precision: 0}}}}});
  chart("cTime", {type: "line", data: {labels: s.timeline.map((t) => t.t), datasets: [
    {label: "Failed", data: s.timeline.map((t) => t.failed), borderColor: css("--crit"), backgroundColor: css("--crit") + "26", fill: true, tension: .3},
    {label: "Successful", data: s.timeline.map((t) => t.success), borderColor: css("--acc"), backgroundColor: css("--acc"), tension: .3}]},
    options: {maintainAspectRatio: false, scales: {y: {beginAtZero: true, ticks: {precision: 0}}}}});
}

/* ---------------- alerts ---------------- */
function filtered() {
  const q = S.q.toLowerCase().trim();
  let l = S.alerts.filter((a) => (!S.sev || a.severity === S.sev) && (!S.st || a.status === S.st) && (!S.rule || a.rule === S.rule) &&
    (!q || [a.title, a.ip, a.user, a.host, a.details, a.mitre].join(" ").toLowerCase().includes(q)));
  if (S.sort === "time") l = [...l].sort((a, b) => (a.first_seen < b.first_seen ? 1 : -1));
  return l;
}
function vAlerts() {
  const al = S.alerts;
  const kp = [["Total", al.length, "acc"], ["Critical", al.filter((a) => a.severity === "Critical").length, "crit"],
    ["High", al.filter((a) => a.severity === "High").length, "high"], ["Unresolved", al.filter(unresolved).length, "ml"]];
  const rules = [...new Map(al.map((a) => [a.rule, a.title])).entries()];
  $("#view").innerHTML = `
  <div class="kpis">${kp.map(kpi).join("")}</div>
  <div class="card">
    <div class="chips" id="fSev"><span class="chip" data-v="">All severities</span>${SEVS.map((s) => `<span class="chip" data-v="${s}">${s}</span>`).join("")}
      <span class="sep"></span><span class="chip" data-st="">All statuses</span>${Object.entries(STATUS).map(([k, v]) => `<span class="chip" data-st="${k}">${v}</span>`).join("")}
      <span class="muted small" id="tot" style="margin-left:auto"></span></div>
    <div class="filters">
      <select id="fRule"><option value="">All detections</option>${rules.map(([k, t]) => `<option value="${esc(k)}">${esc(t)}</option>`).join("")}</select>
      <select id="fSort"><option value="score">Sort: highest risk</option><option value="time">Sort: newest</option></select>
      <a class="btn" href="/api/runs/${S.run.id}/export.csv">Export CSV</a>
      <a class="btn" href="/api/runs/${S.run.id}/report" target="_blank" rel="noopener">Report</a>
    </div>
  </div>
  <div class="split"><div class="card list" id="list"></div><div class="card detail" id="detail"></div></div>`;
  $("#fRule").value = S.rule; $("#fSort").value = S.sort;
  $("#fSev").addEventListener("click", (e) => {
    const c = e.target.closest(".chip"); if (!c) return;
    if (c.dataset.st !== undefined) S.st = c.dataset.st; else S.sev = c.dataset.v;
    paintAlerts();
  });
  $("#fRule").onchange = (e) => { S.rule = e.target.value; paintAlerts(); };
  $("#fSort").onchange = (e) => { S.sort = e.target.value; paintAlerts(); };
  $("#list").addEventListener("click", (e) => { const r = e.target.closest(".arow"); if (r) { S.sel = +r.dataset.id; S.tab = "story"; paintAlerts(); } });
  paintAlerts();
}
function paintAlerts() {
  if (!$("#list")) return;
  document.querySelectorAll("#fSev .chip").forEach((c) => c.classList.toggle("on", c.dataset.st !== undefined ? c.dataset.st === S.st : c.dataset.v === S.sev));
  const l = filtered();
  $("#tot").textContent = `${l.length} total`;
  $("#list").innerHTML = l.map((a) => `<div class="arow ${a.id === S.sel ? "sel" : ""}" data-id="${esc(a.id)}">
    <span class="dotc bg-${esc(a.severity)}"></span>
    <div class="amain"><div class="at">${esc(a.title)}</div><div class="as">${esc(a.host)}${a.ip ? " · " + esc(a.ip) : ""}${a.user ? " · " + esc(a.user) : ""}</div></div>
    ${a.ml_score ? '<span class="b ml">ML</span>' : ""}<span class="risk">risk ${esc(a.score)}<i><u style="width:${Number(a.score)}%;background:${sevColor(a.severity)}"></u></i></span>${sevB(a.severity)}${stB(a.status)}
    <span class="when">${short(a.first_seen)}</span></div>`).join("") || '<p class="muted" style="padding:20px">No alerts match these filters.</p>';
  paintDetail();
}
function paintDetail() {
  const a = S.alerts.find((x) => x.id === S.sel);
  const box = $("#detail");
  if (!a) { box.innerHTML = '<p class="muted">Select an alert to see its story, score breakdown, response plan and evidence.</p>'; return; }
  const inc = S.incidents.find((i) => i.alert_ids.includes(a.id));
  const tabs = {story: "Story", score: "Score", response: "Response", evidence: "Evidence", workflow: "Workflow"};
  let body = "";
  if (S.tab === "story") {
    const cur = inc?.timeline.find((t) => t.alert_id === a.id)?.stage;
    body = `<div class="box"><h4>What happened</h4>${esc(a.details)}</div>
    ${a.learned ? `<div class="box learnbox"><h4>Learned from analyst feedback</h4>${esc(a.learned)}</div>` : ""}
    ${a.ml_score ? `<div class="box mlbox"><h4>Machine-learning signal</h4>Isolation Forest anomaly score <b>${esc(a.ml_score)}</b> (0 = normal, 1 = most unusual of all source IPs).
      ${a.flags.includes("ml_only") ? "No detection rule matched: <b>found by the model only</b>." : "A rule also matched, so the model raised the risk score."}</div>` : ""}
    ${inc ? `<div class="box"><h4>Progression · incident #${esc(inc.id)}</h4><div class="stages">${inc.stages.map((s, i) => (i ? '<span class="muted">→</span>' : "") + `<span class="stage ${s === cur ? "cur" : ""}">${esc(s)}</span>`).join("")}</div>
      <p style="margin:10px 0 0">${esc(inc.narrative)}</p></div>` : ""}
    <div class="box"><h4>Facts</h4><div class="facts">
      <div><span>MITRE ATT&amp;CK</span>${esc(a.mitre)} ${esc(TECH[a.mitre] || "")}</div><div><span>Events</span>${esc(a.count)}</div>
      <div><span>Source IP</span>${esc(a.ip || "—")}</div><div><span>User</span>${esc(a.user || "—")}</div>
      <div><span>Host</span>${esc(a.host)}</div><div><span>Time window</span>${esc(a.first_seen)} → ${esc(String(a.last_seen).slice(11))}</div></div></div>`;
  } else if (S.tab === "score") {
    body = `<div class="box"><h4>Why risk ${esc(a.score)}/100</h4>${Object.entries(a.score_breakdown).map(([k, v]) =>
      `<div class="sbar"><span>${esc(k.replace("_", " "))}</span><i class="${v < 0 ? "neg" : ""}" style="width:${Math.max(2, Math.abs(v) / 80 * 220)}px"></i><b>${v < 0 ? "" : "+"}${esc(v)}</b></div>`).join("")}</div>
      <p class="muted small">Severity: Critical ≥ 80, High ≥ 60, Medium ≥ 40, otherwise Low. The sum is capped at 100.</p>`;
  } else if (S.tab === "response") {
    body = `<p><b>${esc(a.response.sla)}</b></p>` + a.response.phases.map((p) => `<div class="phase"><b>${esc(p.phase)}</b><ul>${p.steps.map((s) => `<li>${esc(s)}</li>`).join("")}</ul></div>`).join("");
  } else if (S.tab === "evidence") {
    body = `<pre class="ev">${esc(a.evidence.join("\n"))}</pre>`;
  } else {
    body = `<div class="box"><h4>Analyst workflow</h4><select id="wfSt">${Object.entries(STATUS).map(([k, v]) => `<option value="${k}" ${k === a.status ? "selected" : ""}>${v}</option>`).join("")}</select>
      <textarea id="wfNote" maxlength="1000" placeholder="Investigation notes..." ${S.cfg.demo ? "disabled" : ""}>${esc(a.note)}</textarea>
      <button class="primary" id="wfSave" ${S.cfg.demo ? "disabled" : ""}>Save</button> <span class="muted small" id="wfMsg">${S.cfg.demo ? "Editing is disabled in the public demo." : ""}</span></div>`;
  }
  box.innerHTML = `<div class="dhead"><div class="ring" style="--p:${Number(a.score)};--c:${sevColor(a.severity)}" title="Risk score ${esc(a.score)} of 100"><b>${esc(a.score)}</b></div>
    <div><h3 class="dt">${esc(a.title)}</h3><div class="meta">${sevB(a.severity)}${stB(a.status)}<span>${esc(a.host)}</span><span>·</span><span>${esc(a.first_seen)}</span></div></div></div>
    <div class="tabs">${Object.entries(tabs).map(([k, v]) => `<button class="tab ${k === S.tab ? "on" : ""}" data-t="${k}">${v}</button>`).join("")}</div>${body}`;
  box.querySelectorAll(".tab").forEach((t) => (t.onclick = () => { S.tab = t.dataset.t; paintDetail(); }));
  const save = $("#wfSave");
  if (save) save.onclick = () => guard(async () => {
    await api(`/api/alerts/${a.id}`, {method: "PATCH", headers: {"Content-Type": "application/json"}, body: JSON.stringify({status: $("#wfSt").value, note: $("#wfNote").value})});
    const id = a.id;
    await openRun(S.run.id);             // verdicts can change scores, so reload them
    S.sel = id; S.tab = "workflow"; paintAlerts(); $("#wfMsg").textContent = "Saved";
  });
}

/* ---------------- incidents ---------------- */
function vIncidents() {
  $("#view").innerHTML = S.incidents.map((i) => `<div class="inc i-${esc(i.severity)}">
    <div class="inchead">${sevB(i.severity)}<b>#${esc(i.id)} ${esc(i.title)}</b><span class="risk">risk ${esc(i.score)}</span>
      <span class="muted small" style="margin-left:auto">${esc(i.alert_ids.length)} alert(s) · ${esc(i.first_seen)}</span></div>
    <div class="stages" style="margin:10px 0">${i.stages.map((s, k) => (k ? '<span class="muted">→</span>' : "") + `<span class="stage">${esc(s)}</span>`).join("")}</div>
    <div>${esc(i.narrative)}</div>
    <div class="muted small" style="margin-top:6px">${i.techniques.map((t) => `${esc(t)} ${esc(TECH[t] || "")}`).join(" · ")}</div>
    <div class="tl">${i.timeline.map((t) => `<a class="tlrow" data-id="${esc(t.alert_id)}"><span class="dotc bg-${esc(t.severity)}"></span>
      <span class="muted">${esc(t.time.slice(11))}</span> ${esc(t.stage)} · ${esc(t.title)} <b>${esc(t.score)}</b></a>`).join("")}</div></div>`).join("")
    || '<p class="muted">No incidents.</p>';
  $("#view").onclick = (e) => { const r = e.target.closest(".tlrow"); if (r) { S.sel = +r.dataset.id; S.tab = "story"; S.sev = S.st = S.rule = ""; S.q = ""; $("#gsearch").value = ""; location.hash = "#/alerts"; } };
}

/* ---------------- analyses ---------------- */
function vRuns() {
  $("#view").innerHTML = `${S.cfg.demo ? '<div class="toast info" style="margin:0 0 16px">Public demo: uploads are disabled. Run the bundled sample log.</div>' :
    '<div class="drop" id="drop">Drop an <code>auth.log</code> / syslog file here, or use <b>Upload log</b> above.</div>'}
  <div class="card"><h3>Analysis history</h3><table class="tbl"><thead><tr><th>#</th><th>File</th><th>When</th><th>Lines</th><th>Alerts</th><th>Max risk</th><th></th></tr></thead><tbody>
  ${S.runs.map((r) => `<tr><td>${esc(r.id)}</td><td>${esc(r.filename)}</td><td>${esc(r.created_at)}</td><td>${esc(r.summary.total_lines)}</td><td>${esc(r.summary.alerts)}</td><td>${esc(r.summary.max_score)}</td>
    <td><button data-open="${esc(r.id)}">Open</button> ${S.cfg.demo ? "" : `<button data-del="${esc(r.id)}">Delete</button>`}</td></tr>`).join("") || '<tr><td colspan="7" class="muted">No analyses yet.</td></tr>'}
  </tbody></table></div>`;
  $("#view").onclick = (e) => {
    const o = e.target.closest("[data-open]"), d = e.target.closest("[data-del]");
    if (o) guard(async () => { await openRun(+o.dataset.open); $("#runSel").value = o.dataset.open; location.hash = "#/dashboard"; });
    if (d && confirm("Delete this analysis permanently?")) guard(async () => { await api(`/api/runs/${d.dataset.del}`, {method: "DELETE"}); S.run = null; await loadRuns(); });
  };
  const drop = $("#drop");
  if (drop) {
    drop.ondragover = (e) => { e.preventDefault(); drop.classList.add("over"); };
    drop.ondragleave = () => drop.classList.remove("over");
    drop.ondrop = (e) => { e.preventDefault(); drop.classList.remove("over"); if (e.dataTransfer.files[0]) uploadFile(e.dataTransfer.files[0]); };
  }
}
async function uploadFile(f) {
  await guard(async () => {
    const fd = new FormData(); fd.append("file", f);
    const {run_id} = await api("/api/analyze", {method: "POST", body: fd});
    S.run = null; await loadRuns(run_id); location.hash = "#/dashboard";
  });
}

/* ---------------- rules & MITRE ---------------- */
function vRules() {
  const cnt = {};
  S.alerts.forEach((a) => (cnt[a.rule] = (cnt[a.rule] || 0) + 1));
  $("#view").innerHTML = `<div class="card"><table class="tbl"><thead><tr><th>Detection</th><th>Type</th><th>MITRE</th><th>Base score</th><th>Logic</th><th>Hits in this run</th></tr></thead><tbody>
  ${S.rules.map((r) => `<tr><td><b>${esc(r.title)}</b></td><td><span class="b ${r.type === "ML" ? "ml" : "st-new"}">${esc(r.type)}</span></td><td>${esc(r.mitre)}</td>
    <td>${esc(r.base)}</td><td class="muted">${esc(r.description)}</td><td>${esc(cnt[r.rule] || 0)}</td></tr>`).join("")}</tbody></table></div>
  <p class="muted small">Final score = base + frequency + privilege + timing + host criticality + external IP + attack chain + ML anomaly - analyst feedback (0 to 100).</p>
  <div class="card" id="learned"></div>`;
  paintLearned();
}
function paintLearned() {
  guard(async () => {
    const f = await api("/api/feedback");
    const box = $("#learned");
    if (!box) return;
    box.innerHTML = `<h3>What the system learned from analyst verdicts</h3>
    ${f.rules.length ? `<table class="tbl"><thead><tr><th>Detection</th><th>Judged sources</th><th>False positives</th><th>Reduction for new sources</th></tr></thead><tbody>
      ${f.rules.map((r) => `<tr><td>${esc(r.rule)}</td><td>${esc(r.verdicts)}</td><td>${esc(r.false_positives)}</td><td>${r.penalty ? "-" + esc(r.penalty) : "none"}</td></tr>`).join("")}</tbody></table>
      ${f.sources.map((s) => `<div class="row"><span>${esc(s.rule)} from <span class="mono">${esc(s.source)}</span></span><b>-${esc(s.penalty)}</b></div>`).join("")}
      ${S.cfg.demo ? "" : '<p><button id="forget">Forget everything learned</button></p>'}` :
      '<p class="muted">Nothing yet. Set an alert to "False positive" or "Resolved" in its Workflow tab.</p>'}
    <p class="muted small">A source marked as a false positive loses 30 points for the same detection. After ${esc(f.min_verdicts)} judged sources, a mostly-wrong detection loses up to 15 points everywhere.</p>`;
    const b = $("#forget");
    if (b) b.onclick = () => guard(async () => {
      await api("/api/feedback", {method: "DELETE"});
      if (S.run) await openRun(S.run.id); else paintLearned();
    });
  });
}

/* ---------------- live attack ---------------- */
let liveTimer = null;
function stopLive() { clearInterval(liveTimer); liveTimer = null; }
function vLive() {
  $("#view").innerHTML = `
  <div class="card"><div class="filters" style="margin:0"><select id="simSel"></select>
    <button class="primary" id="simStart">Start attack</button>
    <span class="muted small" id="simInfo">Simulated log, replayed through the real pipeline. Nothing is saved.</span></div></div>
  <div class="split"><div class="card"><h3>Incoming log</h3><pre class="ev live" id="simLog"></pre></div>
    <div class="card"><h3>Alerts raised by the analyzer</h3><div class="gauge"><b id="simMax">0</b><span>highest risk score</span></div><div id="simAlerts"><p class="muted">Waiting for events...</p></div></div></div>`;
  guard(async () => {
    const list = await api("/api/simulations");
    if ($("#simSel")) $("#simSel").innerHTML = list.map((s) => `<option value="${esc(s.key)}">${esc(s.title)}</option>`).join("");
  });
  $("#simStart").onclick = () => guard(async () => {
    stopLive();
    const d = await api(`/api/simulations/${$("#simSel").value}`);
    if (!$("#simLog")) return;
    stopLive();
    $("#simLog").textContent = ""; $("#simMax").textContent = "0";
    $("#simAlerts").innerHTML = '<p class="muted">Waiting for events...</p>';
    $("#simInfo").textContent = `Source under watch: ${d.attacker} · ${d.background} background log lines from normal users`;
    let n = 0, shown = 0;
    const seen = new Set();
    liveTimer = setInterval(() => {
      const f = d.frames[n++];
      $("#simLog").textContent += d.lines.slice(shown, f.upto).join("\n") + "\n";
      shown = f.upto;
      $("#simLog").scrollTop = $("#simLog").scrollHeight;
      $("#simMax").textContent = f.alerts.length ? f.alerts[0].score : 0;
      $("#simMax").style.color = f.alerts.length ? sevColor(f.alerts[0].severity) : "";
      if (f.alerts.length) $("#simAlerts").innerHTML = f.alerts.map((a) => `<div class="box ${seen.has(a.key) ? "" : "new"}">
        <div class="inchead">${sevB(a.severity)}<b>${esc(a.title)}</b><span class="risk" style="margin-left:auto">risk ${esc(a.score)}</span></div>
        <div class="muted small" style="margin-top:6px">${esc(a.details)}</div></div>`).join("");
      f.alerts.forEach((a) => seen.add(a.key));
      if (n >= d.frames.length) {
        stopLive();
        if (!f.alerts.length) $("#simAlerts").innerHTML = '<p class="muted">The analyzer raised no alert.</p>';
      }
    }, 700);
  });
}

/* ---------------- evaluation ---------------- */
function vEval() {
  $("#view").innerHTML = '<p class="muted">Running the detectors on the labelled logs...</p>';
  guard(async () => {
    const e = await api("/api/evaluation");
    if (location.hash !== "#/eval") return;
    const pc = (v) => Math.round(v * 100) + "%";
    const cell = (s, m) => {
      if (!s.total) return "-";
      const n = s.flagged[m], good = s.attack ? n / s.total : 1 - n / s.total;
      return `<span class="score ${good >= 0.8 ? "good" : good >= 0.4 ? "mid" : "bad"}">${n}/${s.total}</span>`;
    };
    const table = (title, rows) => `<div class="card"><h3>${title}</h3><table class="tbl"><thead><tr><th>Scenario</th>${e.methods.map((m) => `<th>${esc(m.label)}</th>`).join("")}</tr></thead><tbody>
      ${rows.map((s) => `<tr><td>${esc(s.label)}</td>${e.methods.map((m) => `<td>${cell(s, m.key)}</td>`).join("")}</tr>`).join("")}</tbody></table></div>`;
    $("#view").innerHTML = `
    <div class="grid3 even">${e.methods.map((m) => `<div class="card"><h3>${esc(m.label)}</h3>
      <div class="facts"><div><span>Precision</span><b class="big">${pc(m.precision)}</b></div><div><span>Recall</span><b class="big">${pc(m.recall)}</b></div>
      <div><span>F1</span>${pc(m.f1)}</div><div><span>Attackers caught</span>${esc(m.tp)} of ${esc(m.tp + m.fn)}</div>
      <div><span>Attackers missed</span>${esc(m.fn)}</div><div><span>False alarms</span>${esc(m.fp)}</div></div></div>`).join("")}</div>
    ${table("Attacks: how many were flagged (more is better)", e.scenarios.filter((s) => s.attack))}
    ${table("Legitimate users: how many were flagged (fewer is better)", e.scenarios.filter((s) => !s.attack))}
    <p class="muted small">Measured per source IP over ${esc(e.trials)} labelled logs generated by this project (fixed random seeds, so the numbers are repeatable).
    Precision = how many flagged IPs were really attackers. Recall = how many attackers were flagged.
    The data is simulated: these numbers compare the methods with each other and are not a claim about real-world accuracy.</p>`;
  });
}
function vMitre() {
  const hits = {};
  S.alerts.forEach((a) => (hits[a.mitre] = (hits[a.mitre] || 0) + 1));
  const covered = [...new Set(S.rules.map((r) => r.mitre))];
  const by = {};
  covered.forEach((t) => (by[TACTIC[t] || "Other"] ||= []).push(t));
  $("#view").innerHTML = `<p class="sub">${Object.keys(hits).length} of ${covered.length} covered techniques observed in this analysis. Red = detected.</p>
  <div class="tactics">${TACTIC_ORDER.filter((t) => by[t]).map((tac) => `<div class="tcol"><h4>${esc(tac)}</h4>${by[tac].map((t) =>
    `<div class="tech ${hits[t] ? "hit" : ""}"><b>${esc(t)}</b> ${esc(TECH[t] || "")}<div class="muted small">${hits[t] ? esc(hits[t]) + " alert(s)" : "covered, not observed"}</div></div>`).join("")}</div>`).join("")}</div>`;
}

/* ---------------- wiring ---------------- */
$("#fileInput").addEventListener("change", (e) => { const f = e.target.files[0]; e.target.value = ""; if (f) uploadFile(f); });
$("#sampleBtn").addEventListener("click", () => guard(async () => {
  const {run_id} = await api("/api/analyze-sample", {method: "POST"});
  S.run = null; await loadRuns(run_id);
  if (!["#/alerts", "#/incidents"].includes(location.hash)) location.hash = "#/dashboard";
}));
$("#runSel").addEventListener("change", (e) => guard(() => openRun(+e.target.value)));
let tm;
$("#gsearch").addEventListener("input", (e) => {
  clearTimeout(tm);
  tm = setTimeout(() => { S.q = e.target.value; if (location.hash !== "#/alerts") location.hash = "#/alerts"; else paintAlerts(); }, 200);
});
$("#menuBtn").addEventListener("click", () => $("#side").classList.toggle("open"));
window.addEventListener("hashchange", route);
// Dashboard shortcuts: a severity card or an attacker IP opens Alerts already filtered.
document.addEventListener("click", (e) => {
  const el = e.target.closest("[data-sev], [data-q]");
  if (!el) return;
  S.sev = el.dataset.sev || ""; S.st = S.rule = ""; S.q = el.dataset.q || ""; S.sel = null;
  $("#gsearch").value = S.q;
});
$("#themeBtn").addEventListener("click", () => {
  const t = document.documentElement.dataset.theme === "light" ? "dark" : "light";
  document.documentElement.dataset.theme = t;
  try { localStorage.setItem("theme", t); } catch (e) {}
  if ((location.hash || "#/dashboard") === "#/dashboard") route();
});
guard(async () => {
  S.cfg = await api("/api/config");
  S.rules = await api("/api/rules");
  if (S.cfg.demo) {
    $("#uploadLbl").hidden = true; $("#demoPill").hidden = false;
    toast("Public demo: uploads and edits are disabled. Press Run sample log to explore.", true);
  }
  await loadRuns();
});
