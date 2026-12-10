/* AegisWAF Security Console - frontend (vanilla JS, no external libraries) */
const API = window.PREFIX + "/api";
const $ = (s, r = document) => r.querySelector(s);
const $$ = (s, r = document) => [...r.querySelectorAll(s)];
const esc = s => String(s ?? "").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const ago = ts => { const s = Math.max(0, Date.now() / 1000 - ts); return s < 60 ? `${Math.floor(s)}s ago` : s < 3600 ? `${Math.floor(s / 60)}m ago` : s < 86400 ? `${Math.floor(s / 3600)}h ago` : `${Math.floor(s / 86400)}d ago`; };
const tstr = ts => new Date(ts * 1000).toLocaleString();
const dur = s => s < 60 ? `${s}s` : s < 3600 ? `${Math.floor(s / 60)}m` : s < 86400 ? `${Math.floor(s / 3600)}h ${Math.floor(s % 3600 / 60)}m` : `${Math.floor(s / 86400)}d ${Math.floor(s % 86400 / 3600)}h`;

async function api(path, opts = {}) {
  const o = { headers: {}, ...opts };
  if (o.json !== undefined) { o.method = o.method || "POST"; o.headers["Content-Type"] = "application/json"; o.body = JSON.stringify(o.json); }
  const r = await fetch(API + path, o);
  if (r.status === 401) { location.href = window.PREFIX + "/login"; throw new Error("auth"); }
  return r.json();
}

const CAT = {
  sqli: ["SQL Injection", "#ff4d6d", "💉"], nosqli: ["NoSQL Injection", "#ff7a8f", "🧬"], xss: ["Cross-Site Scripting", "#ffb547", "📜"],
  lfi: ["Path Traversal / LFI", "#ff8a4c", "📂"], rfi: ["Remote File Inclusion", "#ff9e6b", "🌐"], cmdi: ["Command Injection", "#ff6bd6", "💻"],
  ssrf: ["SSRF", "#4da3ff", "🔁"], xxe: ["XXE", "#5fd0ff", "📄"], ssti: ["Template Injection", "#b48cff", "🧩"],
  log4shell: ["Log4Shell / JNDI", "#e879f9", "☕"], crlf: ["CRLF Injection", "#a3e635", "↩"], scanner: ["Scanner / Bot", "#facc15", "🤖"],
  recon: ["Sensitive File Probe", "#fbbf24", "🔍"], protocol: ["Protocol Violation", "#94a3b8", "⚠"], ratelimit: ["Rate Limit / DoS", "#f97316", "🌊"],
  bruteforce: ["Brute Force", "#fb7185", "🔑"], blacklist: ["Blacklisted IP", "#64748b", "⛔"], ml: ["AI-Detected Anomaly", "#7c6cff", "🧠"],
  leak: ["Data Leakage", "#22d3ee", "🩸"], custom: ["Custom Rule", "#94a3b8", "✳"],
};
const cat = k => CAT[k] || [k || "Unknown", "#94a3b8", "•"];
const ICONS = {
  overview: '<path d="M3 13h8V3H3zM13 21h8V11h-8zM3 21h8v-6H3zM13 3v6h8V3z"/>',
  live: '<path d="M2 12h4l3-8 4 16 3-8h6"/>',
  logs: '<path d="M4 6h16M4 12h16M4 18h10"/>',
  simulator: '<circle cx="12" cy="12" r="9"/><circle cx="12" cy="12" r="5"/><circle cx="12" cy="12" r="1.5"/>',
  testlab: '<path d="M9 3h6M10 3v6L4 20h16L14 9V3"/>',
  ai: '<path d="M9 3a3 3 0 0 0-3 3v1a3 3 0 0 0-2 5 3 3 0 0 0 2 5v1a3 3 0 0 0 6 0V3zM15 3a3 3 0 0 1 3 3v1a3 3 0 0 1 2 5 3 3 0 0 1-2 5v1a3 3 0 0 1-6 0"/>',
  rules: '<path d="M12 2l8 3v6c0 5-3.5 9-8 11-4.5-2-8-6-8-11V5l8-3z"/>',
  ips: '<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3a14 14 0 0 1 0 18M12 3a14 14 0 0 0 0 18"/>',
  settings: '<circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.6 1.6 0 0 0 .3 1.8l.1.1a2 2 0 1 1-2.8 2.8l-.1-.1a1.6 1.6 0 0 0-2.7 1.1V21a2 2 0 1 1-4 0v-.1A1.6 1.6 0 0 0 7 19.4l-.1.1a2 2 0 1 1-2.8-2.8l.1-.1a1.6 1.6 0 0 0-1.1-2.7H3a2 2 0 1 1 0-4h.1A1.6 1.6 0 0 0 4.6 7l-.1-.1a2 2 0 1 1 2.8-2.8l.1.1a1.6 1.6 0 0 0 2.7-1.1V3a2 2 0 1 1 4 0v.1a1.6 1.6 0 0 0 2.7 1.1l.1-.1a2 2 0 1 1 2.8 2.8l-.1.1a1.6 1.6 0 0 0 1.1 2.7H21a2 2 0 1 1 0 4h-.1a1.6 1.6 0 0 0-1.5 1z"/>',
};
const PAGES = {
  overview: ["Overview", "Real-time security posture of your website"],
  live: ["Live Attack Feed", "Every request, as it happens"],
  logs: ["Security Logs", "Search, filter and export every decision"],
  simulator: ["Attack Simulator", "Launch real attacks against your site and watch them get stopped"],
  testlab: ["Test Lab", "Automated benchmark: detection rate and false positives"],
  ai: ["AI Center", "Machine-learning model, explainability and self-learning"],
  rules: ["Rules Engine", "Signature rules (OWASP CRS-inspired), toggles and custom rules"],
  ips: ["IP Control", "Blacklist, whitelist and auto-banned attackers"],
  settings: ["Settings", "Tune the protection engine"],
};
const S = { page: "overview", window: 3600, lastId: 0, stats: null, settings: {}, feedPaused: false, feedThreats: false, sound: false, newThreats: 0, timers: [] };

/* ============================== shell ============================== */
function buildNav() {
  const groups = [["overview", "live", "logs"], ["simulator", "testlab", "ai"], ["rules", "ips", "settings"]];
  $("#nav").innerHTML = groups.map(g => g.map(k => `<button data-p="${k}"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">${ICONS[k]}</svg>${PAGES[k][0]}${k === "live" ? '<span class="badge hidden" id="live-badge">0</span>' : ""}</button>`).join("")).join('<div class="sep"></div>');
  $$("#nav button").forEach(b => b.onclick = () => go(b.dataset.p));
  $$("#modes button").forEach(b => b.onclick = () => setMode(b.dataset.mode));
  $("#overlay").onclick = closeDrawer;
  document.addEventListener("keydown", e => { if (e.key === "Escape") closeDrawer(); });
}
function go(p) {
  S.page = p; location.hash = p;
  $$("#nav button").forEach(b => b.classList.toggle("active", b.dataset.p === p));
  $("#page-title").textContent = PAGES[p][0]; $("#page-sub").textContent = PAGES[p][1];
  S.timers.forEach(clearInterval); S.timers = [];
  if (p === "live") { S.newThreats = 0; updateBadge(); }
  const fn = { overview: pOverview, live: pLive, logs: pLogs, simulator: pSimulator, testlab: pTestlab, ai: pAI, rules: pRules, ips: pIPs, settings: pSettings }[p];
  $("#content").innerHTML = ""; fn();
}
async function setMode(m) {
  if (m === "off" && !confirm("Turn the WAF OFF? Attacks will reach your website unfiltered.")) return;
  S.settings = await api("/settings", { json: { mode: m } }); paintMode();
  toast(m === "block" ? "Protection ON: blocking attacks" : m === "monitor" ? "Monitor mode: attacks are logged, not blocked" : "WAF is OFF", "", m === "block" ? "ok" : "");
}
function paintMode() { $$("#modes button").forEach(b => b.classList.toggle("on", b.dataset.mode === S.settings.mode)); }
function updateBadge() { const b = $("#live-badge"); if (!b) return; b.textContent = S.newThreats > 99 ? "99+" : S.newThreats; b.classList.toggle("hidden", !S.newThreats || S.page === "live"); }

function toast(title, sub = "", kind = "", onclick = null) {
  const t = document.createElement("div"); t.className = "toast " + kind;
  t.innerHTML = `<b>${esc(title)}</b>${sub ? `<span>${esc(sub)}</span>` : ""}`;
  if (onclick) t.onclick = onclick;
  $("#toasts").prepend(t); setTimeout(() => t.remove(), 5000);
  while ($("#toasts").children.length > 4) $("#toasts").lastChild.remove();
}
function beep() { try { const a = new (window.AudioContext || window.webkitAudioContext)(), o = a.createOscillator(), g = a.createGain(); o.frequency.value = 880; o.type = "square"; g.gain.value = .03; o.connect(g); g.connect(a.destination); o.start(); setTimeout(() => { o.stop(); a.close(); }, 120); } catch (e) { } }

/* background poller: new events -> toasts, feed, badge */
async function poll() {
  try {
    const d = await api(`/events?since_id=${S.lastId}&limit=60`);
    $("#live-dot").classList.remove("off"); $("#live-txt").textContent = "Live";
    const evs = d.events.reverse();
    if (S.lastId === 0) { S.lastId = evs.length ? evs[evs.length - 1].id : 0; if (!evs.length) { const l = await api("/events?limit=1"); S.lastId = l.events[0]?.id || 0; } return; }
    for (const e of evs) {
      S.lastId = Math.max(S.lastId, e.id);
      if (e.action !== "allowed") {
        if (S.page !== "live") S.newThreats++;
        if (evs.length < 8) toast(`${e.action === "blocked" ? "⛔ Blocked" : "👁 Flagged"}: ${cat(e.category)[0]}`, `${e.ip}  ${e.method} ${e.path}${e.query ? "?" + e.query : ""}`.slice(0, 90), "", () => openEvent(e.id));
        if (S.sound) beep();
      }
      if (S.page === "live") addFeedItem(e, true);
    }
    updateBadge();
  } catch (e) { $("#live-dot").classList.add("off"); $("#live-txt").textContent = "Reconnecting…"; }
}
async function refreshSide() {
  try {
    const s = await api("/stats?window=60"); $("#sf-upstream").textContent = s.upstream || "—";
    $("#sf-uptime").textContent = dur(s.uptime); $("#sf-ai").innerHTML = s.ai_ready && s.ai_enabled ? '<span style="color:var(--teal)">active</span>' : '<span style="color:var(--red)">off</span>';
  } catch (e) { }
}

/* ============================== OVERVIEW ============================== */
async function pOverview() {
  $("#content").innerHTML = `
  <div class="row" style="justify-content:space-between;margin-bottom:14px"><div class="tabs" id="win">
    ${[[900, "15 min"], [3600, "1 hour"], [86400, "24 hours"], [604800, "7 days"]].map(([v, l]) => `<button data-w="${v}" class="${S.window == v ? "on" : ""}">${l}</button>`).join("")}</div>
    <div class="row"><button class="btn btn-sm" onclick="go('simulator')">🎯 Launch attack simulation</button></div></div>
  <div class="grid g-kpi" id="kpis"></div>
  <div class="grid g-2 mt">
    <div class="card scan"><h3>🌐 Traffic & Attacks <span class="right small muted">allowed vs blocked</span></h3><div id="ch-area" style="height:250px"></div></div>
    <div class="card"><h3>🔥 Threat Level <span class="right small muted">last 5 minutes</span></h3><div id="ch-gauge" style="display:grid;place-items:center"></div>
      <div id="threat-txt" class="small muted" style="text-align:center;margin-top:4px"></div>
      <div class="sec" style="margin-top:14px">Defense layers</div><div class="layers" id="layers" style="grid-template-columns:1fr 1fr"></div></div>
  </div>
  <div class="grid g-3 mt">
    <div class="card"><h3>🎯 Attack Types</h3><div class="row" style="gap:16px;align-items:center"><div id="ch-donut"></div><div id="donut-legend" class="list" style="flex:1"></div></div></div>
    <div class="card"><h3>☠️ Top Attackers <span class="right small muted">click for profile</span></h3><div id="top-ips" class="list"></div></div>
    <div class="card"><h3>📍 Most Targeted Paths</h3><div id="top-paths" class="list"></div></div>
  </div>
  <div class="card mt"><h3>⚡ Latest threats <span class="right"><button class="btn btn-sm btn-ghost" onclick="go('live')">Open live feed →</button></span></h3><div class="feed" id="mini-feed"></div></div>`;
  $$("#win button").forEach(b => b.onclick = () => { S.window = +b.dataset.w; pOverview(); });
  await drawOverview();
  S.timers.push(setInterval(drawOverview, 3000));
}
async function drawOverview() {
  if (S.page !== "overview") return;
  const [s, ev] = await Promise.all([api(`/stats?window=${S.window}`), api("/events?threats=1&limit=6")]);
  S.stats = s;
  const tl = s.timeline;
  const k = [
    ["Total Requests", s.total, `${Charts.fmt(s.all_time_total)} all time`, "#4da3ff", tl.map(t => t.allowed + t.blocked + t.monitored)],
    ["Attacks Blocked", s.blocked, `${Charts.fmt(s.all_time_blocked)} all time`, "#ff4d6d", tl.map(t => t.blocked)],
    ["Block Rate", s.block_rate + "%", "of all traffic", "#ffb547", null],
    ["Unique Attackers", s.attackers, `${s.banned} IPs banned now`, "#ff6bd6", null],
    ["AI Detections", s.ml_detections, `${s.ml_only} caught by AI only`, "#7c6cff", null],
    ["Avg. Inspection", s.avg_latency_ms + " ms", "WAF processing time", "#36e2c4", null],
  ];
  $("#kpis").innerHTML = k.map(([l, v, f, c, sp]) => `<div class="card kpi" style="--c:${c}"><div class="lbl"><span style="color:${c}">●</span>${l}</div><div class="val">${v}</div><div class="foot">${f}</div>${sp ? Charts.spark(sp, c) : ""}</div>`).join("");
  Charts.area($("#ch-area"), tl, [{ key: "allowed", color: "#36e2c4", label: "Allowed" }, { key: "monitored", color: "#ffb547", label: "Flagged" }, { key: "blocked", color: "#ff4d6d", label: "Blocked" }], { height: 250, window: S.window });
  Charts.gauge($("#ch-gauge"), s.threat_level, { label: s.threat_level >= 70 ? "UNDER ATTACK" : s.threat_level >= 35 ? "ELEVATED" : "NORMAL", width: 230 });
  $("#threat-txt").textContent = `${s.recent_threats} threats in the last 5 minutes`;
  const st = S.settings;
  const layers = [["Signature rules", `${s.rules_enabled}/${s.rules_total} active`, s.mode !== "off"], ["AI model", s.ai_ready ? "trained & loaded" : "not loaded", s.ai_enabled && s.ai_ready && s.mode !== "off"],
  ["Rate limiter", `${st.rate_limit_requests}/${st.rate_limit_window}s`, st.rate_limit_enabled && s.mode !== "off"], ["Brute-force guard", `${st.bruteforce_attempts} tries/${st.bruteforce_window}s`, st.bruteforce_enabled && s.mode !== "off"],
  ["Auto-ban", `${st.autoban_attacks} attacks → ban`, st.autoban_enabled && s.mode !== "off"], ["Response shield", "hides DB errors", st.response_inspection && s.mode !== "off"]];
  $("#layers").innerHTML = layers.map(([n, d, on]) => `<div class="layer"><span class="st ${on ? "" : "off"}"></span><div><b>${n}</b><small>${d}</small></div></div>`).join("");
  const items = s.categories.map(c => ({ label: cat(c.category)[0], value: c.n, color: cat(c.category)[1] }));
  Charts.donut($("#ch-donut"), items, { size: 170, label: "attacks" });
  $("#donut-legend").innerHTML = items.length ? items.slice(0, 7).map(i => `<div class="li" style="padding:4px"><span style="color:${i.color}">●</span><span style="flex:1">${esc(i.label)}</span><span class="n">${i.value}</span></div>`).join("") : '<div class="empty">No attacks yet 🎉</div>';
  const mx = Math.max(1, ...s.top_ips.map(i => i.n));
  $("#top-ips").innerHTML = s.top_ips.length ? s.top_ips.map(i => `<div class="li click" style="cursor:pointer" onclick="ipProfile('${esc(i.ip)}')"><span class="mono" style="width:130px">${esc(i.ip)}</span><div class="bar"><i style="width:${i.n / mx * 100}%"></i></div><span class="n">${i.n}</span></div>`).join("") : '<div class="empty">No attackers</div>';
  const mp = Math.max(1, ...s.top_paths.map(i => i.n));
  $("#top-paths").innerHTML = s.top_paths.length ? s.top_paths.map(i => `<div class="li"><span class="mono trunc" style="width:150px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${esc(i.path)}</span><div class="bar"><i style="width:${i.n / mp * 100}%;background:linear-gradient(90deg,#7c6cff,#4da3ff)"></i></div><span class="n">${i.n}</span></div>`).join("") : '<div class="empty">—</div>';
  $("#mini-feed").innerHTML = ev.events.length ? ev.events.map(feedHTML).join("") : '<div class="empty">No threats detected yet. Try the Attack Simulator!</div>';
  bindFeed($("#mini-feed"));
}

/* ============================== LIVE FEED ============================== */
function feedHTML(e) {
  const [cn, cc, ci] = e.action === "allowed" ? ["Allowed", "#36e2c4", "✓"] : cat(e.category);
  const url = `${e.method} ${e.path}${e.query ? "?" + tryDecode(e.query) : ""}`;
  return `<div class="fitem ${e.action}" data-id="${e.id}"><div class="ico" style="color:${cc}">${ci}</div>
    <div style="min-width:0"><div class="t">${e.action === "allowed" ? "Normal request" : esc(cn)} <span class="pill ${e.action}">${e.action}</span> ${e.ml_prob >= .6 && e.action !== "allowed" ? '<span class="pill ai">🧠 AI ' + Math.round(e.ml_prob * 100) + "%</span>" : ""}</div>
    <div class="s">${esc(url)}</div></div>
    <div style="text-align:right"><div class="mono small">${esc(e.ip)}</div><div class="small dim">${ago(e.ts)} · score ${e.score}</div></div></div>`;
}
function bindFeed(root) { $$(".fitem", root).forEach(n => n.onclick = () => openEvent(+n.dataset.id)); }
function addFeedItem(e, fresh) {
  const f = $("#feed"); if (!f || S.feedPaused) return;
  if (S.feedThreats && e.action === "allowed") return;
  const empty = $(".empty", f); if (empty) empty.remove();
  f.insertAdjacentHTML("afterbegin", feedHTML(e));
  const n = f.firstElementChild; n.onclick = () => openEvent(e.id);
  if (fresh && e.action !== "allowed") { n.classList.add("flash"); setTimeout(() => n.classList.remove("flash"), 1500); }
  while (f.children.length > 120) f.lastChild.remove();
  const c = $("#feed-count"); if (c) c.textContent = +c.textContent + 1;
}
async function pLive() {
  $("#content").innerHTML = `<div class="card"><h3>📡 Live stream
    <span class="right row"><label class="row small" style="margin:0;gap:8px"><span class="switch"><input type="checkbox" id="f-th" ${S.feedThreats ? "checked" : ""}><span></span></span>Threats only</label>
    <label class="row small" style="margin:0;gap:8px"><span class="switch"><input type="checkbox" id="f-snd" ${S.sound ? "checked" : ""}><span></span></span>Sound</label>
    <button class="btn btn-sm" id="f-pause">${S.feedPaused ? "▶ Resume" : "⏸ Pause"}</button></span></h3>
    <div class="small muted mb">Showing new events: <b id="feed-count">0</b>. Click any row to open the request inspector.</div>
    <div class="feed" id="feed"><div class="empty">Waiting for traffic… open your website through the WAF or use the Attack Simulator.</div></div></div>`;
  $("#f-th").onchange = e => { S.feedThreats = e.target.checked; pLive(); };
  $("#f-snd").onchange = e => S.sound = e.target.checked;
  $("#f-pause").onclick = () => { S.feedPaused = !S.feedPaused; $("#f-pause").textContent = S.feedPaused ? "▶ Resume" : "⏸ Pause"; };
  const d = await api(`/events?limit=40${S.feedThreats ? "&threats=1" : ""}`);
  if (d.events.length) { $("#feed").innerHTML = d.events.map(feedHTML).join(""); bindFeed($("#feed")); }
}

/* ============================== LOGS ============================== */
const LOGQ = { action: "", category: "", search: "", offset: 0, limit: 50 };
async function pLogs() {
  $("#content").innerHTML = `<div class="card"><div class="row wrap" style="margin-bottom:14px">
    <input id="lg-s" placeholder="Search IP, path, payload, incident ID…" style="max-width:340px" value="${esc(LOGQ.search)}">
    <select id="lg-a" style="max-width:150px"><option value="">All actions</option><option value="blocked">Blocked</option><option value="monitored">Flagged</option><option value="allowed">Allowed</option></select>
    <select id="lg-c" style="max-width:220px"><option value="">All categories</option>${Object.entries(CAT).map(([k, v]) => `<option value="${k}">${v[0]}</option>`).join("")}</select>
    <div class="spacer" style="flex:1"></div>
    <a class="btn btn-sm" href="${API}/events/export.csv">⬇ Export CSV</a><a class="btn btn-sm" href="${API}/events/export.csv?threats=1">⬇ Threats CSV</a>
    <button class="btn btn-sm btn-danger" id="lg-clear">🗑 Clear logs</button></div>
    <div style="overflow:auto"><table class="tbl"><thead><tr><th>Time</th><th>Action</th><th>Client IP</th><th>Request</th><th>Category</th><th>Score</th><th>AI</th><th>Status</th></tr></thead><tbody id="lg-body"></tbody></table></div>
    <div class="row" style="justify-content:space-between;margin-top:12px"><span class="small muted" id="lg-info"></span><div class="row"><button class="btn btn-sm" id="lg-prev">← Prev</button><button class="btn btn-sm" id="lg-next">Next →</button></div></div></div>`;
  $("#lg-a").value = LOGQ.action; $("#lg-c").value = LOGQ.category;
  let deb; $("#lg-s").oninput = e => { clearTimeout(deb); deb = setTimeout(() => { LOGQ.search = e.target.value; LOGQ.offset = 0; loadLogs(); }, 300); };
  $("#lg-a").onchange = e => { LOGQ.action = e.target.value; LOGQ.offset = 0; loadLogs(); };
  $("#lg-c").onchange = e => { LOGQ.category = e.target.value; LOGQ.offset = 0; loadLogs(); };
  $("#lg-prev").onclick = () => { LOGQ.offset = Math.max(0, LOGQ.offset - LOGQ.limit); loadLogs(); };
  $("#lg-next").onclick = () => { LOGQ.offset += LOGQ.limit; loadLogs(); };
  $("#lg-clear").onclick = async () => { if (confirm("Delete ALL logs?")) { await api("/events/clear", { json: {} }); loadLogs(); } };
  loadLogs();
  S.timers.push(setInterval(() => { if (LOGQ.offset === 0) loadLogs(); }, 5000));
}
async function loadLogs() {
  const q = new URLSearchParams({ action: LOGQ.action, category: LOGQ.category, search: LOGQ.search, offset: LOGQ.offset, limit: LOGQ.limit });
  const d = await api("/events?" + q);
  $("#lg-body").innerHTML = d.events.length ? d.events.map(e => `<tr class="click" data-id="${e.id}"><td class="small" title="${tstr(e.ts)}">${new Date(e.ts * 1000).toLocaleTimeString()}<div class="dim">${new Date(e.ts * 1000).toLocaleDateString()}</div></td>
    <td><span class="pill ${e.action}">${e.action}</span></td><td class="mono small">${esc(e.ip)}</td>
    <td><div class="trunc mono small"><b>${esc(e.method)}</b> ${esc(e.path)}${e.query ? "?" + esc(e.query) : ""}</div>${e.matches.length ? `<div class="small dim trunc">${esc(e.matches[0].name)}</div>` : ""}</td>
    <td>${e.category ? `<span style="color:${cat(e.category)[1]}">${cat(e.category)[2]}</span> ${esc(cat(e.category)[0])}` : '<span class="dim">—</span>'}</td>
    <td>${e.score}</td><td>${e.ml_prob != null ? `<span style="color:${e.ml_prob >= .6 ? "#b3a9ff" : "var(--dim)"}">${Math.round(e.ml_prob * 100)}%</span>` : "—"}</td><td class="mono small">${e.status}</td></tr>`).join("") : `<tr><td colspan="8" class="empty">No logs match.</td></tr>`;
  $$("#lg-body tr.click").forEach(r => r.onclick = () => openEvent(+r.dataset.id));
  $("#lg-info").textContent = `Showing ${d.total ? LOGQ.offset + 1 : 0}–${Math.min(LOGQ.offset + LOGQ.limit, d.total)} of ${d.total}`;
  $("#lg-prev").disabled = LOGQ.offset === 0; $("#lg-next").disabled = LOGQ.offset + LOGQ.limit >= d.total;
}

/* ============================== INSPECTOR DRAWER ============================== */
function openDrawer(html) { $("#drawer").innerHTML = html; $("#drawer").classList.add("open"); $("#overlay").classList.add("open"); $("#drawer").scrollTop = 0; }
function closeDrawer() { $("#drawer").classList.remove("open"); $("#overlay").classList.remove("open"); }
function highlight(text, needles) {
  let out = esc(text);
  needles.filter(n => n && n.length >= 2).sort((a, b) => b.length - a.length).slice(0, 6).forEach(n => {
    const pat = esc(n).replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    try { out = out.replace(new RegExp(pat, "gi"), m => `<mark>${m}</mark>`); } catch (e) { }
  });
  return out;
}
const tryDecode = s => { let o = s || ""; for (let i = 0; i < 3; i++) { try { const d = decodeURIComponent(o.replace(/\+/g, " ")); if (d === o) break; o = d; } catch (e) { break; } } return o; };

async function openEvent(id) {
  openDrawer(`<div class="dh"><b>Loading…</b></div>`);
  const e = await api(`/event/${id}`);
  if (e.error) return openDrawer(`<div class="dh"><b>Not found</b></div>`);
  const x = e.explanation, [cn, cc, ci] = e.action === "allowed" ? ["Allowed request", "#36e2c4", "✓"] : cat(e.category);
  const needles = e.matches.map(m => m.matched).concat((e.ml_top || []).map(t => t.token.trim()));
  const decodedQ = tryDecode(e.query), decodedB = tryDecode(e.body);
  const probs = e.ml_prob != null ? e.ml_prob : null;
  const curl = `curl -i '${location.origin}${e.path}${e.query ? "?" + e.query : ""}'${e.method !== "GET" ? ` -X ${e.method}` : ""}${e.body ? ` --data '${e.body.replace(/'/g, "'\\''")}'` : ""}${e.ua ? ` -A '${e.ua.replace(/'/g, "")}'` : ""}`;
  openDrawer(`
  <div class="dh"><div style="font-size:22px;color:${cc}">${ci}</div><div style="flex:1;min-width:0"><b>${esc(cn)}</b><div class="small muted mono">Incident ${esc(e.incident)} · Event #${e.id}</div></div><button class="btn btn-sm btn-ghost" onclick="closeDrawer()">✕</button></div>
  <div class="db">
    <div class="verdict ${e.action}"><div style="font-size:26px">${e.action === "blocked" ? "⛔" : e.action === "monitored" ? "👁" : "✅"}</div>
      <div><h4>${esc(x.headline)}</h4><div class="small muted">${tstr(e.ts)} · from <span class="mono">${esc(e.ip)}</span> · HTTP ${e.status} · inspected in ${e.latency_ms} ms</div></div></div>
    ${x.what ? `<div class="sec">🧑‍🏫 What happened (plain English)</div><div class="explain">${esc(x.what)}
      ${x.how.length ? `<div style="margin-top:10px"><b>How AegisWAF detected it:</b><ul>${x.how.map(h => `<li>${esc(h)}</li>`).join("")}</ul></div>` : ""}
      ${x.evasion ? `<div style="margin-top:8px;color:#ffd18a">🥷 ${esc(x.evasion)}</div>` : ""}
      <div style="margin-top:8px;color:var(--teal)">🛠 Fix in the app: ${esc(x.fix)}</div></div>` : ""}
    <div class="sec">📨 Request</div>
    <div class="kv"><span>Method / Path</span><span class="mono">${esc(e.method)} ${esc(e.path)}</span><span>Client IP</span><span class="mono">${esc(e.ip)} <a href="#" onclick="ipProfile('${esc(e.ip)}');return false">profile →</a></span><span>User-Agent</span><span class="mono small" style="word-break:break-all">${esc(e.ua) || '<span class="dim">(empty)</span>'}</span></div>
    ${e.query ? `<div class="sec">Query string (decoded, suspicious parts highlighted)</div><div class="code">${highlight(decodedQ, needles)}</div>` : ""}
    ${e.body ? `<div class="sec">Body (decoded)</div><div class="code">${highlight(decodedB, needles)}</div>` : ""}
    ${e.matches.length ? `<div class="sec">🛡 Matched rules</div><table class="tbl"><thead><tr><th>Rule</th><th>Detection</th><th>Where</th><th>Severity</th><th>+Score</th></tr></thead><tbody>
      ${e.matches.map(m => `<tr><td class="mono small">${m.rule_id}</td><td>${esc(m.name)}${m.matched ? `<div class="mono small dim" style="word-break:break-all">“${esc(m.matched)}”</div>` : ""}</td><td class="small">${esc(m.location)}</td><td><span class="pill ${m.severity}">${m.severity}</span></td><td>+${m.score}</td></tr>`).join("")}
      <tr><td colspan="4" style="text-align:right"><b>Total anomaly score</b> (block at ≥ ${S.settings.block_threshold})</td><td><b>${e.score}</b></td></tr></tbody></table>` : ""}
    ${probs != null ? `<div class="sec">🧠 AI analysis</div><div class="card" style="padding:14px">
      <div class="row" style="justify-content:space-between"><span>Attack probability</span><b style="color:${probs >= .85 ? "var(--red)" : probs >= .6 ? "var(--amber)" : "var(--teal)"}">${(probs * 100).toFixed(1)}%</b></div>
      <div class="pbar" style="margin:8px 0 12px"><i style="width:${probs * 100}%;background:linear-gradient(90deg,#36e2c4,#ffb547,#ff4d6d)"></i></div>
      <div class="small muted">${probs >= .5 ? `AI's verdict: looks like <b style="color:#cfc9ff">${esc(cat(e.ml_label)[0])}</b>` : "AI's verdict: looks like normal traffic"}</div>
      ${(e.ml_top || []).length ? `<div class="small muted" style="margin:10px 0 6px">Text fragments that pushed the AI towards "attack" (explainable AI):</div><div class="tokens">${e.ml_top.map(t => `<span class="tok" title="weight ${t.weight}">${esc(t.token)}</span>`).join("")}</div>` : ""}</div>` : ""}
    <div class="sec">⚙️ Actions</div>
    <div class="row wrap">
      <button class="btn btn-danger btn-sm" onclick="banIP('${esc(e.ip)}')">⛔ Ban this IP</button>
      <button class="btn btn-sm" onclick="whiteIP('${esc(e.ip)}')">✅ Whitelist IP</button>
      ${e.action !== "allowed" ? `<button class="btn btn-ok btn-sm" onclick="labelEv(${e.id},'benign')">👍 False positive (teach AI it's safe)</button>` : ""}
      <button class="btn btn-sm" style="border-color:#7c6cff66;color:#cfc9ff" onclick="labelEv(${e.id},'attack')">🧠 Confirm attack (teach AI)</button>
      <button class="btn btn-sm btn-ghost" id="cp-curl">📋 Copy as cURL</button>
    </div>${e.label ? `<div class="small muted" style="margin-top:8px">Analyst label: <b>${esc(e.label)}</b></div>` : ""}
  </div>`);
  $("#cp-curl").onclick = () => { navigator.clipboard?.writeText(curl); toast("Copied cURL command", "", "ok"); };
}
async function labelEv(id, label) {
  const r = await api(`/event/${id}/label`, { json: { label } });
  toast(label === "benign" ? "Marked as false positive" : "Confirmed as attack", `AI will learn this on next retrain. Learned samples: ${Object.values(r.learned || {}).reduce((a, b) => a + b, 0)}`, "ok");
  openEvent(id);
}
async function banIP(ip) { const reason = prompt(`Ban ${ip}? Reason:`, "Manual ban from dashboard"); if (reason === null) return; await api("/ips", { json: { ip, kind: "black", reason } }); toast(`IP ${ip} banned`, "", "ok"); }
async function whiteIP(ip) { if (!confirm(`Whitelist ${ip}? Its requests will NOT be inspected.`)) return; await api("/ips", { json: { ip, kind: "white", reason: "Trusted (dashboard)" } }); toast(`IP ${ip} whitelisted`, "", "ok"); }
async function ipProfile(ip) {
  openDrawer(`<div class="dh"><b>Loading…</b></div>`);
  const p = await api(`/ip/${encodeURIComponent(ip)}`);
  openDrawer(`<div class="dh"><div style="font-size:22px">🕵️</div><div style="flex:1"><b class="mono">${esc(ip)}</b><div class="small muted">Attacker profile</div></div><button class="btn btn-sm btn-ghost" onclick="closeDrawer()">✕</button></div>
  <div class="db"><div class="grid g-3">
    <div class="card kpi"><div class="lbl">Requests</div><div class="val">${p.total || 0}</div></div>
    <div class="card kpi" style="--c:#ff4d6d"><div class="lbl">Threats</div><div class="val" style="color:var(--red)">${p.threats || 0}</div></div>
    <div class="card kpi"><div class="lbl">Status</div><div class="val" style="font-size:18px">${p.listed ? (p.listed.kind === "black" ? "⛔ Banned" : "✅ Trusted") : "Active"}</div><div class="foot">${p.listed ? esc(p.listed.reason || "") + (p.listed.expires ? " · until " + new Date(p.listed.expires * 1000).toLocaleTimeString() : " · permanent") : ""}</div></div></div>
    <div class="small muted mt">First seen ${p.first ? tstr(p.first) : "—"} · last seen ${p.last ? tstr(p.last) : "—"}</div>
    <div class="sec">Attack types used</div><div class="row wrap">${(p.categories || []).map(c => `<span class="pill" style="color:${cat(c.category)[1]}">${cat(c.category)[2]} ${esc(cat(c.category)[0])} × ${c.n}</span>`).join("") || '<span class="dim">none</span>'}</div>
    <div class="sec">Actions</div><div class="row">${p.listed ? `<button class="btn btn-sm" onclick="unlistIP('${esc(ip)}')">Remove from ${p.listed.kind}list</button>` : `<button class="btn btn-danger btn-sm" onclick="banIP('${esc(ip)}').then(()=>ipProfile('${esc(ip)}'))">⛔ Ban IP</button><button class="btn btn-sm" onclick="whiteIP('${esc(ip)}').then(()=>ipProfile('${esc(ip)}'))">✅ Whitelist</button>`}</div>
    <div class="sec">Recent requests</div><div class="feed" id="ip-feed">${p.recent.map(feedHTML).join("")}</div></div>`);
  bindFeed($("#ip-feed"));
}
async function unlistIP(ip) { await api(`/ips/${encodeURIComponent(ip)}`, { method: "DELETE" }); toast(`${ip} removed from list`, "", "ok"); if ($("#drawer").classList.contains("open")) ipProfile(ip); if (S.page === "ips") pIPs(); }

/* ============================== SIMULATOR ============================== */
const SC_META = { normal: ["😇", "#36e2c4"], sqli: ["💉", "#ff4d6d"], xss: ["📜", "#ffb547"], lfi: ["📂", "#ff8a4c"], cmdi: ["💻", "#ff6bd6"], ssrf: ["🔁", "#4da3ff"], ssti: ["🧩", "#b48cff"], evasion: ["🥷", "#7c6cff"], scanner: ["🤖", "#facc15"], bruteforce: ["🔑", "#fb7185"], dos: ["🌊", "#f97316"] };
async function pSimulator() {
  const sc = await api("/scenarios");
  $("#content").innerHTML = `
  <div class="card glow mb"><div class="row wrap" style="justify-content:space-between"><div><h3 style="margin:0">🎯 Launch real attacks through the firewall</h3>
    <div class="small muted" style="margin-top:4px">Each button sends genuine HTTP attack requests to <span class="mono">${esc(S.settings.upstream_url)}</span> <b>through AegisWAF</b>, from simulated attacker IPs. Switch mode to <b>Off</b> to show what happens without protection.</div></div>
    <button class="btn btn-primary" id="sim-all">🚀 Launch full attack campaign</button></div></div>
  <div class="sc-grid">${Object.entries(sc).map(([k, v]) => `<div class="sc" style="border-top:2px solid ${SC_META[k]?.[1] || "#999"}"><div class="row" style="justify-content:space-between"><span class="em">${SC_META[k]?.[0] || "•"}</span><span class="pill">${v.count} requests</span></div>
    <b>${esc(v.title)}</b><div class="ex">${esc(tryDecode(v.examples[0] || ""))}</div><button class="btn btn-sm ${k === "normal" ? "btn-ok" : ""}" data-sc="${k}">${k === "normal" ? "Send normal traffic" : "Launch attack"}</button></div>`).join("")}</div>
  <div class="grid g-2 mt"><div class="card"><h3>🖥 Attack console <span class="right row"><span class="small muted" id="sim-sum"></span><button class="btn btn-sm btn-ghost" onclick="$('#console').innerHTML=''">Clear</button></span></h3>
    <div class="console" id="console"><div class="dim">$ waiting for launch…</div></div></div>
    <div class="card"><h3>🛠 Custom request builder</h3>
      <div class="field-row"><div><label>Method</label><select id="cr-m"><option>GET</option><option>POST</option><option>PUT</option><option>DELETE</option></select></div><div><label>Attacker IP</label><input id="cr-ip" value="198.51.100.77"></div></div>
      <label>Path</label><input id="cr-p" class="mono" value="${esc(S.settings.sim_search_path || "/search")}">
      <label>Query string</label><input id="cr-q" class="mono" value="${esc(S.settings.sim_search_param || "q")}=' OR 1=1--">
      <label>Body</label><textarea id="cr-b" rows="3" placeholder="username=admin&password=x"></textarea>
      <div class="field-row"><div><label>Content-Type</label><select id="cr-ct"><option value="">(none)</option><option>application/x-www-form-urlencoded</option><option>application/json</option><option>application/xml</option></select></div>
      <div><label>User-Agent</label><input id="cr-ua" class="mono" value="Mozilla/5.0 (Macintosh) Chrome/120"></div></div>
      <button class="btn btn-primary btn-block" style="margin-top:14px" id="cr-send">Send through WAF</button><div id="cr-out" class="mt"></div></div></div>`;
  $$("[data-sc]").forEach(b => b.onclick = () => launch(b.dataset.sc, b));
  $("#sim-all").onclick = e => launch("campaign", e.target);
  $("#cr-send").onclick = async () => {
    const r = await api("/custom-request", { json: { method: $("#cr-m").value, path: $("#cr-p").value, query: $("#cr-q").value, body: $("#cr-b").value, ctype: $("#cr-ct").value, ua: $("#cr-ua").value, ip: $("#cr-ip").value } });
    $("#cr-out").innerHTML = `<div class="verdict ${r.action}" style="cursor:pointer" onclick="openEvent(${r.event_id})"><div style="font-size:22px">${r.action === "blocked" ? "⛔" : r.action === "allowed" ? "✅" : "👁"}</div><div><h4>${esc(r.action?.toUpperCase())} · HTTP ${r.status}</h4><div class="small muted">${esc(r.reason || "No threats detected")}${r.ml_prob != null ? ` · AI ${Math.round(r.ml_prob * 100)}%` : ""}<br>Click to open the full inspection →</div></div></div>`;
  };
}
async function launch(name, btn) {
  const old = btn.textContent; btn.disabled = true; btn.textContent = "Attacking…";
  const con = $("#console"); if (con.querySelector(".dim")) con.innerHTML = "";
  con.insertAdjacentHTML("beforeend", `<div style="color:#7c6cff;margin:6px 0">$ aegis-sim --scenario ${esc(name)} --target ${esc(S.settings.upstream_url)}</div>`);
  try {
    const r = await api("/simulate", { json: { scenario: name } });
    let i = 0, blocked = 0;
    for (const x of r.results) {
      await new Promise(res => setTimeout(res, name === "dos" ? 15 : 70));
      const cls = x.action === "blocked" ? "no" : x.action === "allowed" ? "ok" : "mo"; if (x.action === "blocked") blocked++;
      con.insertAdjacentHTML("beforeend", `<div class="cl" onclick="openEvent(${x.event_id})"><span class="${cls}">${x.action === "blocked" ? "BLOCKED" : x.action === "allowed" ? "ALLOWED" : String(x.action).toUpperCase()}</span><span class="dim">${esc(x.ip)}</span><span style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${esc(x.label)} <span class="dim">${esc(x.method)} ${esc(x.path)}${x.query ? "?" + esc(tryDecode(x.query)).slice(0, 80) : ""}</span></span><span class="dim">${x.status}</span></div>`);
      con.scrollTop = con.scrollHeight; i++;
    }
    con.insertAdjacentHTML("beforeend", `<div style="margin:6px 0 12px;color:${blocked ? "#ff8fa3" : "#36e2c4"}">→ ${esc(r.name)}: ${blocked}/${r.results.length} blocked</div>`);
    con.scrollTop = con.scrollHeight;
    $("#sim-sum").textContent = `${blocked}/${r.results.length} blocked`;
  } finally { btn.disabled = false; btn.textContent = old; }
}

/* ============================== TEST LAB ============================== */
async function pTestlab() {
  $("#content").innerHTML = `
  <div class="card glow"><div class="row wrap" style="justify-content:space-between"><div><h3 style="margin:0">🧪 Automated security benchmark</h3>
    <div class="small muted" style="margin-top:4px">Fires the full independent test suite (real-world attack payloads + tricky normal requests that a weak WAF wrongly blocks) through the live firewall.</div></div>
    <button class="btn btn-primary" id="lab-run">▶ Run full test suite</button></div><div id="lab-prog" class="mt hidden"><div class="progress"><i id="lab-bar" style="width:0"></i></div><div class="small muted" id="lab-ptxt" style="margin-top:6px"></div></div></div>
  <div id="lab-res"></div>
  <div class="card mt"><h3>📊 Comparison with the original WAFinity project <span class="right small muted">offline evaluation · same test set</span></h3><div id="cmp"></div></div>`;
  $("#lab-run").onclick = async () => { await api("/testlab", { json: {} }); labPoll(); };
  const ev = await api("/evaluation"); drawCompare(ev);
  const lab = await api("/testlab"); if (lab.running) labPoll(); else drawLab(lab.result);
}
function drawCompare(ev) {
  if (!ev.summary) { $("#cmp").innerHTML = '<div class="empty">Run <span class="mono">python -m tests.evaluate</span> to generate the comparison.</div>'; return; }
  const order = ["original", "rules", "ai", "hybrid"].filter(k => ev.summary[k]);
  $("#cmp").innerHTML = `<div class="grid g-2e"><div><div class="sec" style="margin-top:0">Attack detection rate (higher is better)</div><div id="cmp-d"></div></div><div><div class="sec" style="margin-top:0">False positive rate (lower is better)</div><div id="cmp-f"></div></div></div>
   <div class="small muted mt">Test set: ${ev.attacks} attacks · ${ev.benign} normal requests. "AegisWAF (rules + AI)" is the hybrid engine running now.</div>`;
  Charts.hbars($("#cmp-d"), order.map(k => ({ label: ev.names[k], values: [{ v: ev.summary[k].detection_rate, color: k === "hybrid" ? "linear-gradient(90deg,#36e2c4,#7c6cff)" : k === "original" ? "#64748b" : "#4da3ff" }] })), { max: 100, suffix: "%", lw: 190, vw: 52 });
  Charts.hbars($("#cmp-f"), order.map(k => ({ label: ev.names[k], values: [{ v: ev.summary[k].false_positive_rate, color: k === "original" ? "#ff4d6d" : "#ffb547" }] })), { max: Math.max(5, ...order.map(k => ev.summary[k].false_positive_rate)), suffix: "%", lw: 190, vw: 52 });
}
async function labPoll() {
  $("#lab-prog").classList.remove("hidden"); $("#lab-run").disabled = true;
  const t = setInterval(async () => {
    const l = await api("/testlab"); if (!$("#lab-bar")) return clearInterval(t);
    $("#lab-bar").style.width = (l.total ? l.progress / l.total * 100 : 0) + "%"; $("#lab-ptxt").textContent = `Sending request ${l.progress} of ${l.total}…`;
    if (!l.running) { clearInterval(t); $("#lab-prog").classList.add("hidden"); $("#lab-run").disabled = false; drawLab(l.result); toast("Test suite finished", `${l.result?.detection_rate}% detection · ${l.result?.false_positive_rate}% false positives`, "ok"); }
  }, 600);
  S.timers.push(t);
}
const LABF = { f: "all" };
function drawLab(r) {
  if (!r) { $("#lab-res").innerHTML = `<div class="card mt empty">No live test run yet. Click <b>Run full test suite</b>.</div>`; return; }
  const cats = Object.entries(r.by_category);
  $("#lab-res").innerHTML = `<div class="grid g-3 mt">
    <div class="card"><h3>Attack detection</h3><div class="ring-wrap"><div id="rg1"></div><div><div class="big" style="color:var(--teal)">${r.detected}/${r.attacks}</div><div class="muted small">attacks blocked</div></div></div></div>
    <div class="card"><h3>False positives</h3><div class="ring-wrap"><div id="rg2"></div><div><div class="big" style="color:${r.false_positives ? "var(--amber)" : "var(--teal)"}">${r.false_positives}/${r.benign}</div><div class="muted small">normal requests wrongly blocked</div></div></div></div>
    <div class="card"><h3>Run info</h3><div class="kv"><span>Finished</span><span>${tstr(r.finished)}</span><span>Duration</span><span>${r.duration}s</span><span>Requests</span><span>${r.attacks + r.benign}</span><span>Mode</span><span>live HTTP through WAF</span></div></div></div>
  <div class="card mt"><h3>Detection by attack category</h3><div id="lab-cats"></div></div>
  <div class="card mt"><h3>Every test request <span class="right tabs" id="lab-f"><button data-f="all">All</button><button data-f="att">Attacks</button><button data-f="ben">Normal</button><button data-f="bad">Problems</button></span></h3>
    <div style="overflow:auto;max-height:520px"><table class="tbl"><thead><tr><th>Type</th><th>Request</th><th>Expected</th><th>Result</th><th>Score</th><th>AI</th></tr></thead><tbody id="lab-rows"></tbody></table></div></div>`;
  Charts.ring($("#rg1"), r.detection_rate, "#36e2c4", 110, "detected");
  Charts.ring($("#rg2"), r.false_positive_rate, r.false_positives ? "#ffb547" : "#36e2c4", 110, "false pos.");
  Charts.hbars($("#lab-cats"), cats.map(([k, v]) => ({ label: `${cat(k)[2]} ${cat(k)[0]}`, values: [{ v: Math.round(v.detected / v.total * 100), color: cat(k)[1] }] })), { max: 100, suffix: "%", lw: 200 });
  const rows = f => r.rows.filter(x => f === "all" || (f === "att" && x.expected === "blocked") || (f === "ben" && x.expected === "allowed") || (f === "bad" && ((x.expected === "blocked") !== (x.action === "blocked" || x.action === "monitored"))));
  const paint = () => {
    $$("#lab-f button").forEach(b => b.classList.toggle("on", b.dataset.f === LABF.f));
    const rs = rows(LABF.f);
    $("#lab-rows").innerHTML = rs.length ? rs.map(x => { const ok = (x.expected === "blocked") === (x.action === "blocked" || x.action === "monitored"); return `<tr class="click" onclick="openEvent(${x.event_id})"><td>${x.expected === "allowed" ? "😇 normal" : `${cat(x.label)[2]} ${esc(x.label)}`}</td><td><div class="trunc mono small">${esc(x.method)} ${esc(x.path)}${x.query ? "?" + esc(tryDecode(x.query)) : ""} ${x.body ? esc(x.body.slice(0, 80)) : ""}</div></td><td class="small">${x.expected}</td><td><span class="pill ${x.action}">${x.action}</span> ${ok ? "✅" : "❌"}</td><td>${x.score ?? "—"}</td><td class="small">${x.ml_prob != null ? Math.round(x.ml_prob * 100) + "%" : "—"}</td></tr>`; }).join("") : `<tr><td colspan="6" class="empty">Nothing here 🎉</td></tr>`;
  };
  $$("#lab-f button").forEach(b => b.onclick = () => { LABF.f = b.dataset.f; paint(); }); paint();
}

/* ============================== AI CENTER ============================== */
async function pAI() {
  const d = await api("/ai"); const m = d.info; const learnedTotal = Object.values(d.learned).reduce((a, b) => a + b, 0);
  $("#content").innerHTML = `
  <div class="grid g-2">
    <div class="card glow"><h3>🧠 Model <span class="right"><span class="pill ai">${esc(m.version || "—")}</span></span></h3>
      <div class="kv"><span>Algorithm</span><span>${esc(m.algorithm || "—")}</span><span>Trained</span><span>${m.trained_at ? tstr(m.trained_at) + ` (${m.train_seconds}s)` : "—"}</span>
      <span>Training data</span><span>${(m.base_samples || 0) + (m.learned_samples || 0)} examples (${m.base_samples || 0} generated + ${m.learned_samples || 0} learned from live traffic): ${m.train_samples} for training, ${m.test_samples} held out for testing</span>
      <span>Features</span><span>${m.features || 0} character n-grams</span><span>Classes</span><span>${(m.classes || []).map(c => `<span class="tag">${esc(c)}</span>`).join(" ")}</span></div>
      <div class="sec">How it works</div><div class="small muted" style="line-height:1.7">Every request is decoded, then split into small overlapping text pieces (n-grams like <span class="tag">' or</span> <span class="tag">&lt;scr</span> <span class="tag">../</span>). The model learned which pieces appear in attacks vs normal traffic, outputs an attack probability, and explains which pieces drove its decision. It runs on <b>every</b> request alongside the signature rules, so disguised and new attack variants that no rule matches can still be caught.</div></div>
    <div class="card"><h3>📈 Accuracy on held-out data</h3><div class="grid" style="grid-template-columns:repeat(3,1fr);gap:10px" id="ai-metrics"></div>
      <div class="sec">Confusion matrix (rows = real, columns = predicted)</div><div style="overflow:auto" id="cm"></div><div class="small dim" style="margin-top:8px">Scores above are on the held-out part of the training set. The tougher, independent benchmark is in the Test Lab.</div></div>
  </div>
  <div class="grid g-2 mt">
    <div class="card"><h3>🔬 AI Playground <span class="right small muted">type any request or payload</span></h3>
      <textarea id="ai-in" rows="3" placeholder="/search?q=1' UNION SELECT password FROM users--">/search?q=1%27%20UnIoN%20SeLeCt%20password%20FrOm%20users--</textarea>
      <div class="row wrap" style="margin-top:8px">${["/search?q=wireless headphones", "/view?file=..%2f..%2fetc%2fpasswd", "/c?t=<svg/onload=alert(1)>", "/ping?host=8.8.8.8;whoami", "/search?q=O'Neil's book", "/hello?name={{config}}"].map(x => `<button class="btn btn-sm btn-ghost ai-ex">${esc(x)}</button>`).join("")}</div>
      <button class="btn btn-primary btn-block" style="margin-top:12px" id="ai-go">Analyze with AI</button><div id="ai-out" class="mt"></div></div>
    <div class="card"><h3>♻️ Self-learning <span class="right"><label class="row small" style="margin:0;gap:8px">Auto-learn<span class="switch"><input type="checkbox" id="ai-auto" ${d.settings.auto_learn ? "checked" : ""}><span></span></span></label></span></h3>
      <div class="small muted" style="line-height:1.7">AegisWAF keeps learning from your real traffic: requests blocked by critical rules are saved automatically as new attack examples, and every <b>"Confirm attack"</b> or <b>"False positive"</b> click in the inspector becomes a labelled example. <b>Retrain</b> folds them into a new model version.</div>
      <div class="row wrap mt">${Object.entries(d.learned).map(([k, v]) => `<span class="pill">${esc(k)}: ${v}</span>`).join("") || '<span class="dim small">No learned samples yet. Run the Attack Simulator first.</span>'}</div>
      <div class="row wrap mt"><button class="btn btn-primary" id="ai-retrain">🔁 Retrain AI now (${learnedTotal} new samples)</button><button class="btn btn-sm btn-ghost" id="ai-show">View learned samples</button></div>
      <div id="ai-log" class="code mt ${d.training.running || d.training.log.length ? "" : "hidden"}" style="max-height:140px">${esc(d.training.log.join("\n"))}</div>
      <div class="sec">Confidence thresholds</div>
      <label>AI blocks on its own above: <b id="v-bc">${Math.round(d.settings.ml_block_confidence * 100)}%</b></label><input type="range" min="50" max="99" value="${Math.round(d.settings.ml_block_confidence * 100)}" id="ai-bc">
      <label>AI raises a warning (+3 score) above: <b id="v-sc">${Math.round(d.settings.ml_suspect_confidence * 100)}%</b></label><input type="range" min="30" max="95" value="${Math.round(d.settings.ml_suspect_confidence * 100)}" id="ai-sc">
      <div class="row mt"><label class="row small" style="margin:0;gap:8px"><span class="switch"><input type="checkbox" id="ai-en" ${d.settings.ml_enabled ? "checked" : ""}><span></span></span>AI detection enabled</label></div></div>
  </div>
  <div class="card mt"><h3>🗂 Model versions</h3><table class="tbl"><thead><tr><th>Version</th><th>Trained</th><th>Samples</th><th>Learned</th><th>Accuracy</th><th>Precision</th><th>Recall</th><th>F1</th><th>Note</th></tr></thead><tbody>
    ${d.history.map(h => `<tr><td class="mono small">${esc(h.version)}</td><td class="small">${tstr(h.ts)}</td><td>${h.samples}</td><td>${h.learned}</td><td>${pct(h.metrics.accuracy)}</td><td>${pct(h.metrics.precision)}</td><td>${pct(h.metrics.recall)}</td><td>${pct(h.metrics.f1)}</td><td class="small muted">${esc(h.notes || "")}</td></tr>`).join("")}</tbody></table></div>`;
  const mets = [["Accuracy", m.accuracy], ["Precision", m.precision], ["Recall", m.recall], ["F1 score", m.f1], ["Macro F1", m.macro_f1], ["False pos. rate", m.false_positive_rate]];
  $("#ai-metrics").innerHTML = mets.map(([l, v]) => `<div class="card" style="padding:12px;text-align:center"><div class="small muted">${l}</div><div style="font-size:22px;font-weight:800;color:${l.startsWith("False") ? "var(--amber)" : "var(--teal)"}">${pct(v)}</div></div>`).join("");
  if (m.confusion_matrix) {
    const mx = Math.max(...m.confusion_matrix.flat());
    $("#cm").innerHTML = `<table class="cm"><tr><th></th>${m.classes.map(c => `<th>${esc(c)}</th>`).join("")}</tr>${m.confusion_matrix.map((row, i) => `<tr><th style="text-align:right">${esc(m.classes[i])}</th>${row.map((v, j) => `<td style="background:${i === j ? `rgba(54,226,196,${.1 + v / mx * .6})` : v ? "rgba(255,77,109,.35)" : "transparent"}">${v}</td>`).join("")}</tr>`).join("")}</table>`;
  }
  $$(".ai-ex").forEach(b => b.onclick = () => { $("#ai-in").value = b.textContent; analyze(); });
  $("#ai-go").onclick = analyze;
  const save = async o => { S.settings = await api("/settings", { json: o }); };
  $("#ai-bc").oninput = e => $("#v-bc").textContent = e.target.value + "%"; $("#ai-bc").onchange = e => save({ ml_block_confidence: e.target.value / 100 });
  $("#ai-sc").oninput = e => $("#v-sc").textContent = e.target.value + "%"; $("#ai-sc").onchange = e => save({ ml_suspect_confidence: e.target.value / 100 });
  $("#ai-en").onchange = e => save({ ml_enabled: e.target.checked }); $("#ai-auto").onchange = e => save({ auto_learn: e.target.checked });
  $("#ai-retrain").onclick = async () => {
    await api("/ai/retrain", { json: {} }); $("#ai-retrain").disabled = true; $("#ai-log").classList.remove("hidden");
    const t = setInterval(async () => { const x = await api("/ai"); if (!$("#ai-log")) return clearInterval(t); $("#ai-log").textContent = x.training.log.join("\n"); if (!x.training.running) { clearInterval(t); toast("AI retrained", x.info.version, "ok"); pAI(); } }, 800);
    S.timers.push(t);
  };
  $("#ai-show").onclick = async () => {
    const rows = await api("/ai/learned");
    openDrawer(`<div class="dh"><b>Learned samples (${rows.length})</b><span style="flex:1"></span><button class="btn btn-sm btn-ghost" onclick="closeDrawer()">✕</button></div><div class="db"><table class="tbl"><thead><tr><th>Label</th><th>Text the AI learns</th><th>Source</th></tr></thead><tbody>${rows.map(r => `<tr><td><span class="pill">${esc(r.label)}</span></td><td class="mono small" style="word-break:break-all">${esc(r.text.slice(0, 200))}</td><td class="small muted">${esc(r.source)}</td></tr>`).join("") || '<tr><td colspan="3" class="empty">None yet</td></tr>'}</tbody></table></div>`);
  };
  analyze();
}
const pct = v => v == null ? "—" : (v * 100).toFixed(1) + "%";
async function analyze() {
  const r = await api("/ai/analyze", { json: { text: $("#ai-in").value } });
  const col = r.prob >= .85 ? "var(--red)" : r.prob >= .6 ? "var(--amber)" : "var(--teal)";
  const probs = Object.entries(r.probs || {}).sort((a, b) => b[1] - a[1]);
  $("#ai-out").innerHTML = `<div class="verdict ${r.prob >= .85 ? "blocked" : r.prob >= .6 ? "monitored" : "allowed"}"><div style="font-size:26px">${r.prob >= .85 ? "🚨" : r.prob >= .6 ? "⚠️" : "✅"}</div><div><h4 style="color:${col}">${(r.prob * 100).toFixed(1)}% attack probability</h4><div class="small muted">${r.prob >= .5 ? `Looks like <b>${esc(cat(r.attack_guess)[0])}</b>` : "Looks like normal traffic"}${r.evasions?.length ? ` · evasion: ${r.evasions.map(esc).join(", ")}` : ""}</div></div></div>
    ${probs.map(([c, p]) => `<div class="cls-row"><span>${esc(c === "benign" ? "✅ normal" : cat(c)[2] + " " + c)}</span><div class="pbar"><i style="width:${p * 100}%;background:${c === "benign" ? "#36e2c4" : cat(c)[1]}"></i></div><span class="small" style="text-align:right">${(p * 100).toFixed(1)}%</span></div>`).join("")}
    ${r.top?.length ? `<div class="small muted" style="margin:10px 0 6px">Why? Strongest attack clues the AI found:</div><div class="tokens">${r.top.map(t => `<span class="tok">${esc(t.token)}</span>`).join("")}</div>` : ""}
    <div class="small muted" style="margin:10px 0 4px">What the AI sees after decoding:</div><div class="code" style="max-height:90px">${esc(r.normalized)}</div>`;
}

/* ============================== RULES ============================== */
const RULEQ = { open: {}, search: "" };
async function pRules() {
  const d = await api("/rules"); const groups = {};
  d.rules.forEach(r => (groups[r.category] = groups[r.category] || []).push(r));
  const total = d.rules.length, on = d.rules.filter(r => r.enabled).length;
  $("#content").innerHTML = `<div class="grid g-2"><div class="card"><div class="row wrap" style="margin-bottom:6px"><h3 style="margin:0">🛡 ${on}/${total} rules active</h3><span style="flex:1"></span><input id="rl-s" placeholder="Search rules…" style="max-width:240px" value="${esc(RULEQ.search)}"></div>
    <div class="small muted">Rules run on fully decoded input. Each match adds its severity score (critical 5, high 4, medium 3, low 2). A request is blocked when the total reaches the threshold (${S.settings.block_threshold}).</div><div id="rl-groups"></div></div>
    <div><div class="card"><h3>➕ Add custom rule</h3><label>Rule name</label><input id="cu-n" placeholder="Block my secret admin path">
      <label>Regex pattern (case-insensitive, runs on decoded input)</label><input id="cu-p" class="mono" placeholder="/secret-admin|evil-keyword">
      <div class="field-row"><div><label>Severity</label><select id="cu-s"><option value="5">Critical (5)</option><option value="4">High (4)</option><option value="3">Medium (3)</option><option value="2">Low (2)</option></select></div>
      <div><label>Category</label><select id="cu-c">${Object.entries(CAT).map(([k, v]) => `<option value="${k}" ${k === "custom" ? "selected" : ""}>${v[0]}</option>`).join("")}</select></div></div>
      <label>Inspect</label><div class="row wrap small">${["path", "args", "body", "ua", "headers"].map(t => `<label class="row" style="margin:0;gap:5px"><input type="checkbox" class="cu-t" value="${t}" style="width:auto" ${["path", "args", "body"].includes(t) ? "checked" : ""}>${t}</label>`).join("")}</div>
      <label>Test it on a sample</label><input id="cu-x" class="mono" placeholder="/secret-admin?x=1"><div id="cu-res" class="small" style="margin-top:6px"></div>
      <div class="row mt"><button class="btn" id="cu-test">Test regex</button><button class="btn btn-primary" id="cu-add">Add rule</button></div></div>
      <div class="card mt"><h3>🔥 Most triggered rules</h3><div class="list">${d.rules.filter(r => r.hits).sort((a, b) => b.hits - a.hits).slice(0, 8).map(r => `<div class="li"><span class="tag">${r.id}</span><span style="flex:1" class="small">${esc(r.name)}</span><span class="n">${r.hits}</span></div>`).join("") || '<div class="empty">No hits yet</div>'}</div></div></div></div>`;
  const draw = () => {
    const q = RULEQ.search.toLowerCase();
    $("#rl-groups").innerHTML = Object.entries(groups).map(([c, rs]) => {
      const vis = rs.filter(r => !q || (r.name + r.id + r.pattern + c).toLowerCase().includes(q)); if (!vis.length) return "";
      const allOn = rs.every(r => r.enabled), open = RULEQ.open[c] || !!q;
      return `<div class="cat-head" data-c="${c}"><span style="font-size:18px;color:${cat(c)[1]}">${cat(c)[2]}</span><b>${esc(d.categories[c] || cat(c)[0])}</b><span class="small muted">${rs.filter(r => r.enabled).length}/${rs.length} on · ${rs.reduce((s, r) => s + r.hits, 0)} hits</span>
        <label class="switch" onclick="event.stopPropagation()"><input type="checkbox" data-cat="${c}" ${allOn ? "checked" : ""}><span></span></label><span class="dim">${open ? "▾" : "▸"}</span></div>
        ${open ? `<div class="rule-list">${vis.map(r => `<div class="rule"><span class="tag">${r.id}</span><div><div>${esc(r.name)}</div><div class="mono small dim" style="word-break:break-all">${esc(r.pattern.slice(0, 140))}${r.pattern.length > 140 ? "…" : ""}</div></div>
          <span class="pill ${r.severity}">${r.severity}</span><span class="small muted">${r.hits} hits</span>
          <div class="row" style="gap:6px">${r.custom ? `<button class="btn btn-sm btn-danger" data-del="${r.id}">✕</button>` : ""}<label class="switch"><input type="checkbox" data-rule="${r.id}" ${r.enabled ? "checked" : ""}><span></span></label></div></div>`).join("")}</div>` : ""}`;
    }).join("");
    $$(".cat-head").forEach(h => h.onclick = () => { RULEQ.open[h.dataset.c] = !RULEQ.open[h.dataset.c]; draw(); });
    $$("[data-cat]").forEach(i => i.onchange = async () => { await api(`/rules/category/${i.dataset.cat}`, { json: { enabled: i.checked } }); toast(`${cat(i.dataset.cat)[0]} rules ${i.checked ? "enabled" : "disabled"}`, "", "ok"); pRules(); });
    $$("[data-rule]").forEach(i => i.onchange = async () => { await api(`/rules/${i.dataset.rule}/toggle`, { json: { enabled: i.checked } }); toast(`Rule ${i.dataset.rule} ${i.checked ? "enabled" : "disabled"}`, "", "ok"); });
    $$("[data-del]").forEach(b => b.onclick = async () => { if (confirm("Delete custom rule?")) { await api(`/rules/custom/${b.dataset.del}`, { method: "DELETE" }); pRules(); } });
  };
  draw();
  $("#rl-s").oninput = e => { RULEQ.search = e.target.value; draw(); };
  $("#cu-test").onclick = async () => { const r = await api("/rules/test", { json: { pattern: $("#cu-p").value, sample: $("#cu-x").value } }); $("#cu-res").innerHTML = r.error ? `<span style="color:var(--red)">${esc(r.error)}</span>` : r.match ? `<span style="color:var(--red)">✔ MATCH: “${esc(r.matched)}”</span>` : `<span style="color:var(--teal)">No match</span>`; };
  $("#cu-add").onclick = async () => {
    const r = await api("/rules/custom", { json: { name: $("#cu-n").value, pattern: $("#cu-p").value, severity: $("#cu-s").value, category: $("#cu-c").value, targets: $$(".cu-t").filter(c => c.checked).map(c => c.value) } });
    if (r.error) return toast("Could not add rule", r.error); toast("Custom rule added", `ID ${r.id}`, "ok"); pRules();
  };
}

/* ============================== IP CONTROL ============================== */
async function pIPs() {
  const d = await api("/ips"); const black = d.ips.filter(i => i.kind === "black"), white = d.ips.filter(i => i.kind === "white");
  const tbl = rows => rows.length ? `<table class="tbl"><thead><tr><th>IP / Range</th><th>Reason</th><th>Added</th><th>Expires</th><th></th></tr></thead><tbody>${rows.map(i => `<tr><td class="mono"><a href="#" onclick="ipProfile('${esc(i.ip)}');return false">${esc(i.ip)}</a></td><td class="small">${esc(i.reason || "")}</td><td class="small muted">${ago(i.created)}</td><td class="small">${i.expires ? "in " + dur(Math.max(0, Math.round(i.expires - Date.now() / 1000))) : "never"}</td><td><button class="btn btn-sm" onclick="unlistIP('${esc(i.ip)}')">Remove</button></td></tr>`).join("")}</tbody></table>` : '<div class="empty">Empty</div>';
  $("#content").innerHTML = `<div class="grid g-2"><div><div class="card"><h3>⛔ Blacklist <span class="right pill blocked">${black.length}</span></h3><div class="small muted mb">Includes IPs auto-banned for flooding, brute force or repeated attacks. Temporary bans expire automatically.</div>${tbl(black)}</div>
    <div class="card mt"><h3>✅ Whitelist <span class="right pill allowed">${white.length}</span></h3><div class="small muted mb">Trusted IPs skip all inspection (e.g. your office or a monitoring service).</div>${tbl(white)}</div></div>
    <div class="card"><h3>➕ Add IP or range</h3><label>IP address or CIDR range</label><input id="ip-v" class="mono" placeholder="203.0.113.5  or  203.0.113.0/24">
      <label>List</label><select id="ip-k"><option value="black">Blacklist (block)</option><option value="white">Whitelist (trust)</option></select>
      <label>Duration</label><select id="ip-d"><option value="">Permanent</option><option value="300">5 minutes</option><option value="3600">1 hour</option><option value="86400">24 hours</option></select>
      <label>Reason</label><input id="ip-r" placeholder="Suspicious activity">
      <button class="btn btn-primary btn-block mt" id="ip-add">Add</button>
      <div class="sec">Automatic protection</div><div class="small muted" style="line-height:1.8">• Rate limit: <b>${S.settings.rate_limit_requests}</b> requests / <b>${S.settings.rate_limit_window}s</b> → ban ${S.settings.rate_limit_ban_seconds}s<br>• Brute force: <b>${S.settings.bruteforce_attempts}</b> logins / ${S.settings.bruteforce_window}s<br>• Auto-ban: <b>${S.settings.autoban_attacks}</b> attacks / ${S.settings.autoban_window}s → ban ${S.settings.autoban_seconds}s<br><a href="#" onclick="go('settings');return false">Change in Settings →</a></div></div></div>`;
  $("#ip-add").onclick = async () => { const r = await api("/ips", { json: { ip: $("#ip-v").value, kind: $("#ip-k").value, seconds: $("#ip-d").value, reason: $("#ip-r").value } }); if (r.error) return toast("Error", r.error); toast("IP list updated", "", "ok"); pIPs(); };
  S.timers.push(setInterval(() => { if (S.page === "ips" && !document.activeElement?.matches("input,select")) pIPs(); }, 10000));
}

/* ============================== SETTINGS ============================== */
async function pSettings() {
  const s = S.settings = await api("/settings");
  const num = (k, l, h = "") => `<label>${l}</label><input type="number" data-k="${k}" value="${s[k]}">${h ? `<div class="small dim">${h}</div>` : ""}`;
  const sw = (k, l, h = "") => `<div class="row" style="justify-content:space-between;margin:12px 0"><div><div>${l}</div>${h ? `<div class="small dim">${h}</div>` : ""}</div><label class="switch"><input type="checkbox" data-k="${k}" ${s[k] ? "checked" : ""}><span></span></label></div>`;
  $("#content").innerHTML = `<div class="grid g-2e">
    <div class="card"><h3>🌐 Protected website</h3><label>Website address (upstream URL)</label><input data-k="upstream_url" class="mono" value="${esc(s.upstream_url)}"><div class="small dim">Where AegisWAF forwards safe traffic, e.g. http://127.0.0.1:3000 or https://mysite.com</div>
      <div class="sec">Attack Simulator targets</div><div class="field-row"><div><label>Search page path</label><input data-k="sim_search_path" class="mono" value="${esc(s.sim_search_path)}"></div><div><label>Search parameter</label><input data-k="sim_search_param" class="mono" value="${esc(s.sim_search_param)}"></div></div>
      <label>Login page path</label><input data-k="sim_login_path" class="mono" value="${esc(s.sim_login_path)}"></div>
    <div class="card"><h3>🎚 Detection</h3><label>Protection mode</label><select data-k="mode"><option value="block">Block: stop attacks</option><option value="monitor">Monitor: log only</option><option value="off">Off: pass everything</option></select>
      <label>Block threshold: <b id="v-th">${s.block_threshold}</b> <span class="dim">(lower = stricter)</span></label><input type="range" min="2" max="15" data-k="block_threshold" value="${s.block_threshold}" oninput="$('#v-th').textContent=this.value">
      ${sw("ml_enabled", "AI detection", "Machine-learning model checks every request")}${sw("auto_learn", "AI self-learning", "Feed confirmed attacks back into training data")}
      ${sw("response_inspection", "Response shield", "Hide database errors & stack traces from attackers")}${sw("security_headers", "Security headers", "Add X-Frame-Options, nosniff, Referrer-Policy…")}</div>
    <div class="card"><h3>🌊 Rate limiting (DoS)</h3>${sw("rate_limit_enabled", "Enabled")}<div class="field-row"><div>${num("rate_limit_requests", "Max requests")}</div><div>${num("rate_limit_window", "Per seconds")}</div></div>${num("rate_limit_ban_seconds", "Ban duration (s)")}</div>
    <div class="card"><h3>🔑 Brute-force protection</h3>${sw("bruteforce_enabled", "Enabled")}<label>Login paths (comma separated)</label><input data-k="bruteforce_paths" class="mono" value="${esc(s.bruteforce_paths)}"><div class="field-row"><div>${num("bruteforce_attempts", "Max attempts")}</div><div>${num("bruteforce_window", "Per seconds")}</div></div></div>
    <div class="card"><h3>🚫 Auto-ban repeat attackers</h3>${sw("autoban_enabled", "Enabled")}<div class="field-row"><div>${num("autoban_attacks", "Attacks")}</div><div>${num("autoban_window", "Within seconds")}</div></div>${num("autoban_seconds", "Ban duration (s)")}</div>
    <div class="card"><h3>📏 Request limits</h3>${num("max_url_length", "Max URL length (chars)")}${num("max_body_kb", "Max body size (KB)")}</div></div>
    <div class="row mt"><button class="btn btn-primary" id="st-save">💾 Save settings</button><button class="btn btn-ghost" id="st-reset">Reset to defaults</button></div>`;
  $("[data-k=mode]").value = s.mode;
  $("#st-save").onclick = async () => {
    const o = {}; $$("[data-k]").forEach(i => { const k = i.dataset.k; o[k] = i.type === "checkbox" ? i.checked : (i.type === "number" || i.type === "range") ? Number(i.value) : i.value; });
    S.settings = await api("/settings", { json: o }); paintMode(); refreshSide(); toast("Settings saved", "Applied instantly, no restart needed", "ok");
  };
  $("#st-reset").onclick = async () => { if (confirm("Reset all settings to defaults?")) { S.settings = await api("/settings/reset", { json: {} }); paintMode(); pSettings(); } };
}

/* ============================== boot ============================== */
(async function boot() {
  buildNav();
  S.settings = await api("/settings"); paintMode();
  refreshSide(); setInterval(refreshSide, 15000);
  await poll(); setInterval(poll, 2000);
  go(PAGES[location.hash.slice(1)] ? location.hash.slice(1) : "overview");
  addEventListener("hashchange", () => { const h = location.hash.slice(1); if (PAGES[h] && h !== S.page) go(h); });
})();
