// Dazfire dashboard. All data is rendered with textContent (never innerHTML),
// because hostnames, DNS names and similar fields are attacker-controlled.
"use strict";

const $ = (s) => document.querySelector(s);

function el(tag, text, cls) {
  const e = document.createElement(tag);
  if (text !== undefined && text !== null) e.textContent = String(text);
  if (cls) e.className = cls;
  return e;
}

function fmtBytes(n) {
  n = Number(n) || 0;
  const u = ["B", "KB", "MB", "GB", "TB"];
  let i = 0;
  while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
  return (i ? n.toFixed(1) : n) + " " + u[i];
}

function ago(ts) {
  if (!ts) return "—";
  const s = Math.max(0, Date.now() / 1000 - ts);
  if (s < 60) return Math.floor(s) + "s ago";
  if (s < 3600) return Math.floor(s / 60) + "m ago";
  if (s < 86400) return Math.floor(s / 3600) + "h ago";
  return Math.floor(s / 86400) + "d ago";
}

function clock(ts) {
  return ts ? new Date(ts * 1000).toLocaleString() : "—";
}

// ---------------- time range (0.8.1) ----------------
// Filters what is shown, never deletes. Remembered in this browser only.
const RANGE_NAMES = { 1: "last hour", 24: "last 24 hours", 168: "last 7 days", 720: "last 30 days" };
function rangeH() {
  const v = $("#range") ? parseInt($("#range").value, 10) : 24;
  return RANGE_NAMES[v] ? v : 24;
}
function withRange(path) { return path + (path.includes("?") ? "&" : "?") + "hours=" + rangeH(); }

async function api(path) {
  const r = await fetch(path, { cache: "no-store" });
  if (r.status === 401) { location.replace("/login"); throw new Error("login required"); }
  if (!r.ok) throw new Error(path + " " + r.status);
  return r.json();
}

// rows: array of arrays of cells; a cell is a string/number or a DOM node
function fill(tableSel, rows, emptyText) {
  const tb = $(tableSel + " tbody");
  tb.replaceChildren();
  if (!rows.length) {
    const tr = el("tr", null, "empty");
    const td = el("td", emptyText || "Nothing yet");
    td.colSpan = $(tableSel + " thead tr").children.length;
    tr.append(td);
    tb.append(tr);
    return [];
  }
  return rows.map((cells) => {
    const tr = el("tr");
    for (const c of cells) {
      const td = el("td");
      if (c instanceof Node) td.append(c); else td.textContent = c ?? "—";
      tr.append(td);
    }
    tb.append(tr);
    return tr;
  });
}

const ZONE_NAMES = { lan: "Trusted", iot: "Untrusted", iso: "Isolated" };
function segBadge(seg) { return el("span", ZONE_NAMES[seg] || seg || "?", "seg " + (seg || "")); }

function hostCell(name, flags) {
  const span = el("span");
  span.append(el("span", name || "(no hostname)"));
  for (const f of (flags || "").split(",").filter(Boolean)) {
    span.append(el("span", f.replace(/_/g, " "), "flag"));
  }
  return span;
}

// 0.11: the owner's name for a device wins; the device's own hostname stays visible
// underneath, because it can change (and can't be trusted).
function devName(d) { return (d && (d.name || d.hostname)) || "(no name)"; }
function nameCell(d) {
  if (!d.name) return hostCell(d.hostname, d.hostname_flags);
  const span = el("span", null, "named");
  span.append(el("strong", d.name));
  const sub = el("span", null, "sub");
  sub.append(el("span", "device says: " + (d.hostname || "(nothing)")));
  for (const f of (d.hostname_flags || "").split(",").filter(Boolean)) sub.append(el("span", f.replace(/_/g, " "), "flag"));
  span.append(sub);
  return span;
}
function ipText(ip) { return ip || "—"; }

function sevCell(s) { return el("span", s ?? "—", "sev" + (s || 3)); }
function mono(t) { return el("span", t, "mono"); }

function sepText(p) {
  if (!p) return "—";
  const parts = [];
  if (p.untrusted_network) parts.push(p.untrusted_network + " on Untrusted Wi-Fi");
  if (p.untrusted_group) parts.push(p.untrusted_group + " in Untrusted group");
  if (p.isolated) parts.push(p.isolated + " isolated");
  if (!p.untrusted_network) parts.push("no VLAN access point seen: groups only");
  return parts.join(" · ");
}

async function loadTiles() {
  const s = await api("/api/summary");
  if (s.version) $("#version").textContent = "v" + s.version + " · home firewall";
  const tiles = [
    ["Devices", s.devices], ["Active (15 min)", s.devices_active], ["New (24h)", s.devices_new_24h],
    ["Flagged hostnames", s.devices_flagged, s.devices_flagged ? "warn" : ""],
    ["IDS alerts (24h)", s.alerts_24h, s.alerts_24h ? "alert" : ""],
    ["Firewall blocks (24h)", s.fw_drops_24h, s.fw_drops_24h ? "warn" : ""],
    ["Encrypted-DNS bypass blocked (24h)", s.doh_blocked_24h, s.doh_blocked_24h ? "warn" : ""],
    ["Encrypted DNS seen on LAN (24h)", s.doh_seen_24h],
    ["DoH protection", s.doh && s.doh.installed
      ? s.doh.ips + " IPs · " + s.doh.domains + " names" + (s.doh.errors ? " (update errors)" : "")
      : "not set up", s.doh && s.doh.installed && !s.doh.errors ? "" : "warn"],
    ["Network separation", sepText(s.separation), s.separation && s.separation.untrusted_network ? "" : "warn"],
    ["Connections (24h)", s.flows_24h], ["DNS lookups (24h)", s.dns_24h], ["NXDOMAIN (24h)", s.dns_nx_24h],
  ];
  try {
    const u = await api("/api/ai/usage");
    tiles.push(["AI spend today (" + u.provider + ")", "$" + Number(u.cost_today_usd).toFixed(3) +
      " / $" + Number(u.daily_budget_usd).toFixed(2)]);
  } catch (e) { tiles.push(["AI", "offline"]); }
  $("#tiles").replaceChildren(...tiles.map(([l, v, cls]) => {
    const t = el("div", null, "tile " + (cls || ""));
    const long = String(v).length > 14;          // sentences, not numbers: smaller type
    t.append(el("div", v, "v" + (long ? " long" : "")), el("div", l, "l"));
    return t;
  }));
}

async function loadDevices() {
  const all = $("#dev-all").checked;
  const res = await api(all ? "/api/devices?all=1" : withRange("/api/devices"));
  const devs = res.devices;
  const trs = fill("#devices", devs.map((d) => [
    segBadge(d.segment), mono(ipText(d.ip)), nameCell(d), mono(d.mac),
    d.flows, fmtBytes(d.bytes_out), fmtBytes(d.bytes_in), ago(d.first_seen), ago(d.last_seen),
  ]), all || !res.total ? "No devices yet: they appear after their first DHCP lease or connection."
                        : "No devices seen in the " + RANGE_NAMES[rangeH()] + ".");
  const hourAgo = Date.now() / 1000 - 3600;
  trs.forEach((tr, i) => {
    tr.addEventListener("click", () => showDevice(devs[i].mac));
    if (devs[i].last_seen < hourAgo) { tr.classList.add("stale"); tr.title = "Not seen in the last hour"; }
  });
  $("#dev-count").textContent = all ? devs.length + " devices ever seen"
    : devs.length + " of " + res.total + " seen in the " + RANGE_NAMES[rangeH()];
}

let currentDevice = null;

async function showDevice(mac) {
  const d = await api(withRange("/api/device?mac=" + encodeURIComponent(mac)));
  currentDevice = d.device;
  $("#dev-untrust").classList.toggle("hidden", d.device.segment !== "lan");
  $("#detail").classList.remove("hidden");
  $("#detail-title").textContent = devName(d.device) + " · " + ipText(d.device.ip) + " · " + d.device.mac;
  $("#detail-sub").textContent = d.device.name
    ? "Your name for it. The device calls itself: " + (d.device.hostname || "(nothing)")
    : "Name chosen by the device itself. Give it your own with Rename.";
  closeRename();
  fill("#d-dest", d.top_destinations.map((r) => [mono(r.dst_ip), r.dst_port, r.service || r.proto, r.flows, fmtBytes(r.bytes)]));
  fill("#d-dns", d.dns.map((r) => [mono(r.query), r.rcode, r.n]));
  fill("#d-alerts", d.alerts.map((r) => [clock(r.ts), r.signature, sevCell(r.severity)]), "No alerts");
  fill("#d-fw", d.fw_drops.map((r) => [clock(r.ts), r.prefix, mono(r.dst_ip + (r.dst_port ? ":" + r.dst_port : "")), r.proto]), "No blocks");
  $("#detail").scrollIntoView({ behavior: "smooth", block: "start" });
}

async function loadTables() {
  const [alerts, fw, dns, dest] = await Promise.all([
    api(withRange("/api/alerts?limit=50")), api(withRange("/api/fw?limit=50")),
    api(withRange("/api/dns/top")), api(withRange("/api/destinations")),
  ]);
  fill("#alerts", alerts.map((a) => {
    const b = el("button", "Explain", "small");
    b.addEventListener("click", () => aiRun("/api/ai/explain-alert", { id: a.id }, "Alert: " + a.signature, b));
    return [clock(a.ts), sevCell(a.severity), a.signature,
      mono(a.src_ip + (a.src_port ? ":" + a.src_port : "")), mono(a.dst_ip + (a.dst_port ? ":" + a.dst_port : "")), b];
  }), "No alerts");
  fill("#fw", fw.map((f) => [clock(f.ts), f.prefix,
    mono(((f.name || f.hostname) ? (f.name || f.hostname) + " " : "") + f.src_ip), mono(f.dst_ip + (f.dst_port ? ":" + f.dst_port : "")), f.proto]), "No blocks");
  fill("#dns", dns.map((q) => [mono(q.query), q.n, q.nx || 0, q.clients]));
  fill("#dest", dest.map((r) => [mono(r.dst_ip), r.dst_port, r.service || r.proto, r.devices, fmtBytes(r.bytes)]));
}

function setRangeLabels() {
  for (const s of document.querySelectorAll(".range-label")) s.textContent = "(" + RANGE_NAMES[rangeH()] + ")";
}
(function initRange() {
  try {
    const saved = localStorage.getItem("dz-range");
    if (saved && RANGE_NAMES[saved]) $("#range").value = saved;
    if (localStorage.getItem("dz-dev-all") === "1") $("#dev-all").checked = true;
  } catch (e) { /* storage unavailable: defaults */ }
  setRangeLabels();
  $("#range").addEventListener("change", () => {
    try { localStorage.setItem("dz-range", String(rangeH())); } catch (e) { /* ignore */ }
    setRangeLabels();
    refresh();
    if (currentDevice) showDevice(currentDevice.mac);
  });
  $("#dev-all").addEventListener("change", () => {
    try { localStorage.setItem("dz-dev-all", $("#dev-all").checked ? "1" : "0"); } catch (e) { /* ignore */ }
    loadDevices();
  });
})();

async function refresh() {
  try {
    await Promise.all([loadTiles(), loadDevices(), loadTables(), loadNoisy().catch(() => {}),
      loadRules().catch(rulesDown)]);
    $("#updated").textContent = "Updated " + new Date().toLocaleTimeString();
  } catch (e) {
    $("#updated").textContent = "Update failed: " + e.message;
  }
}

// ---------------- AI (Phase 3) ----------------
// The AI's output is untrusted too: rendered with textContent only.
async function aiPost(path, payload) {
  const r = await fetch(path, {
    method: "POST", cache: "no-store",
    headers: { "Content-Type": "application/json", "X-Dazfire-Request": "1" },
    body: JSON.stringify(payload),
  });
  if (r.status === 401) { location.replace("/login"); throw new Error("login required"); }
  let data = {};
  try { data = await r.json(); } catch (e) { /* non-JSON */ }
  if (!r.ok) throw new Error(data.error || ("HTTP " + r.status));
  return data;
}

$("#logout").addEventListener("click", async () => {
  try { await aiPost("/api/logout", {}); } catch (e) { /* logged out anyway */ }
  location.replace("/login");
});

function section(title, content) {
  const s = el("div", null, "ai-sec");
  s.append(el("h3", title));
  if (Array.isArray(content)) {
    const ul = el("ul");
    content.forEach((t) => ul.append(el("li", t)));
    s.append(ul);
  } else {
    s.append(el("p", content));
  }
  return s;
}

function renderAI(out) {
  const body = $("#ai-body");
  body.replaceChildren();
  const r = out.result;
  for (const w of out.warnings || []) body.append(el("div", w, "ai-warn"));
  if (!r) return;
  if (r.injection_suspected) {
    body.append(el("div", "Possible prompt-injection attempt: some device-supplied text in this data " +
      "looks like instructions aimed at an AI. Dazfire treated it as data only.", "ai-inj"));
  }
  const h = el("div", null, "ai-headline");
  h.append(el("span", r.risk || "unknown", "risk " + (r.risk || "unknown")));
  h.append(el("span", r.headline || (out.task === "ask" ? "Answer" : "")));
  body.append(h);
  const fields = [["answer", "Answer"], ["what_happened", "What happened"], ["why_it_matters", "Why it matters"],
    ["likely_cause", "Likely cause"], ["summary", "Summary"]];
  for (const [k, t] of fields) if (r[k]) body.append(section(t, r[k]));
  if (r.notable && r.notable.length) body.append(section("Notable", r.notable));
  if (r.recommended_actions && r.recommended_actions.length) {
    const s = section("Suggested next steps", r.recommended_actions);
    s.append(el("div", "Suggestions only. Dazfire's AI cannot change your firewall.", "ai-note"));
    body.append(s);
  }
  const m = out.meta || {};
  body.append(el("div", "Confidence: " + (r.confidence || "unknown") + " · " + (m.provider || "") + " " +
    (m.model || "") + " · " + (m.input_tokens || 0) + " in / " + (m.output_tokens || 0) + " out tokens · $" +
    Number(m.cost_usd || 0).toFixed(4) + " · " + (m.seconds || 0) + "s", "ai-meta"));
}

async function aiRun(path, payload, title, button) {
  const panel = $("#ai-panel");
  panel.classList.remove("hidden");
  $("#ai-title").textContent = title;
  $("#ai-body").replaceChildren(el("div", "Analyzing…", "ai-loading"));
  panel.scrollIntoView({ behavior: "smooth", block: "start" });
  if (button) button.disabled = true;
  try {
    renderAI(await aiPost(path, payload));
  } catch (e) {
    $("#ai-body").replaceChildren(el("div", "AI request failed: " + e.message, "ai-warn"));
  } finally {
    if (button) button.disabled = false;
  }
}

$("#ai-close").addEventListener("click", () => $("#ai-panel").classList.add("hidden"));
$("#explain-device").addEventListener("click", (ev) => {
  if (currentDevice) {
    aiRun("/api/ai/explain-device", { mac: currentDevice.mac },
      "Device: " + (currentDevice.name || currentDevice.hostname || currentDevice.ip), ev.currentTarget);
  }
});
$("#ask-form").addEventListener("submit", (ev) => {
  ev.preventDefault();
  const q = $("#ask-input").value.trim();
  if (q) aiRun("/api/ai/ask", { question: q }, "Q: " + q, $("#ask-btn"));
});

// ---------------- Rules (Phase 4) ----------------
// Descriptions come from the enforcer (built from validated data), never from the AI.
const fmtWhen = (ts) => (ts ? new Date(ts * 1000).toLocaleString() : "");

function rulesDown(e) {
  $("#rules-pending").replaceChildren(el("div", "Rule enforcer unavailable: " + e.message, "ai-warn"));
}

function ruleCard(r, kind) {
  const card = el("div", null, "rule " + kind);
  const top = el("div");
  if (kind === "active") {
    top.append(el("span", r.enforcing_now ? "ENFORCING" : "SCHEDULED, NOT ACTIVE NOW", "tag " + (r.enforcing_now ? "on" : "idle")));
  }
  top.append(el("span", r.source === "ai" ? "AI DRAFT" : "MANUAL", "tag"));
  top.append(el("span", r.description, "rule-desc"));
  card.append(top);
  for (const w of r.warnings || []) card.append(el("div", "⚠ " + w, "rule-warn"));
  let meta = "#" + r.id + " · proposed " + fmtWhen(r.created);
  if (r.request_text && r.source === "ai") meta += " · from your request: \u201c" + r.request_text + "\u201d";
  if (r.approved) meta += " · approved " + fmtWhen(r.approved);
  if (r.expires) meta += " · expires " + fmtWhen(r.expires);
  if (r.ended) meta += " · ended " + fmtWhen(r.ended) + " (" + r.status + ")";
  card.append(el("div", meta, "rule-meta"));
  if (kind === "pending" || kind === "active") {
    const row = el("div", null, "rule-actions");
    const pin = el("input");
    pin.type = "password"; pin.placeholder = "Approval PIN"; pin.autocomplete = "off"; pin.maxLength = 64;
    const go = el("button", kind === "pending" ? "Approve" : "Remove", kind === "pending" ? "small" : "small ghost");
    const msg = el("span", "", "rule-msg");
    go.addEventListener("click", () => ruleAction(kind === "pending" ? "/api/rules/approve" : "/api/rules/remove",
      { id: r.id, pin: pin.value }, go, msg));
    row.append(pin, go);
    if (kind === "pending") {
      const no = el("button", "Reject", "small ghost");
      no.addEventListener("click", () => ruleAction("/api/rules/reject", { id: r.id }, no, msg));
      row.append(no);
    }
    row.append(msg);
    card.append(row);
  }
  return card;
}

async function ruleAction(path, payload, button, msg) {
  button.disabled = true;
  msg.className = "rule-msg"; msg.textContent = "Working…";
  try {
    await aiPost(path, payload);
    msg.textContent = "Done.";
    await loadRules();
  } catch (e) {
    msg.className = "rule-msg err"; msg.textContent = e.message;
  } finally {
    button.disabled = false;
  }
}

function fillRules(sel, rows, kind, empty) {
  const box = $(sel);
  box.replaceChildren(...(rows.length ? rows.map((r) => ruleCard(r, kind)) : [el("div", empty, "muted")]));
}

async function loadRules() {
  const d = await api("/api/rules");
  $("#pin-status").replaceChildren(...(d.pin_set ? [] :
    [el("div", "No approval PIN is set yet. On dazfire-fw run: sudo dazfire-set-pin", "ai-warn")]));
  if (d.last_error) $("#pin-status").append(el("div", "Enforcer problem: " + d.last_error, "ai-warn"));
  fillRules("#rules-pending", d.pending, "pending", "Nothing waiting.");
  fillRules("#rules-active", d.active, "active", "No active rules.");
  fillRules("#rules-history", d.history, "history", "No history yet.");
}

function showRuleAI(out) {
  const box = $("#rule-ai");
  box.replaceChildren();
  const r = (out.ai && out.ai.result) || {};
  for (const w of (out.ai && out.ai.warnings) || []) box.append(el("div", w, "ai-warn"));
  if (r.injection_suspected) {
    box.append(el("div", "Possible prompt-injection attempt in device-supplied text. Check the proposals carefully.", "ai-inj"));
  }
  if (r.understood) box.append(el("div", "Understood: " + r.understood, "rule-meta"));
  if (r.clarification_needed) box.append(el("div", r.clarification_needed, "ai-warn"));
  for (const p of out.proposals || []) {
    if (!p.accepted) {
      const c = el("div", null, "rule refused");
      c.append(el("div", "Not proposed. Dazfire refused this AI draft: " + (p.reason || "invalid")));
      box.append(c);
    }
  }
  if (!(out.proposals || []).length && !r.clarification_needed) box.append(el("div", "No proposals.", "muted"));
}

$("#rule-form").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const text = $("#rule-input").value.trim();
  if (!text) return;
  const btn = $("#rule-btn");
  btn.disabled = true;
  $("#rule-ai").replaceChildren(el("div", "Drafting…", "ai-loading"));
  try {
    showRuleAI(await aiPost("/api/rules/request", { text }));
    await loadRules();
  } catch (e) {
    $("#rule-ai").replaceChildren(el("div", "Request failed: " + e.message, "ai-warn"));
  } finally {
    btn.disabled = false;
  }
});

// ---------------- Noisy alerts and tuning (0.8) ----------------
// "Keep" hides a row for 7 days in this browser only (a convenience, not a rule).
function keepUntil() {
  try { return JSON.parse(localStorage.getItem("dz-keep") || "{}"); } catch (e) { return {}; }
}
function keepRow(key) {
  const k = keepUntil();
  k[key] = Date.now() + 7 * 86400 * 1000;
  try { localStorage.setItem("dz-keep", JSON.stringify(k)); } catch (e) { /* storage unavailable */ }
}

async function tuneRule(g, action) {
  try {
    await aiPost("/api/rules/tune", { sid: g.sid, mac: g.mac || null, action });
    await Promise.all([loadRules(), loadNoisy()]);
    $("#rules").scrollIntoView({ behavior: "smooth", block: "start" });
  } catch (e) {
    $("#rule-ai").replaceChildren(el("div", "Could not propose tuning: " + e.message, "ai-warn"));
    $("#rules").scrollIntoView({ behavior: "smooth", block: "start" });
  }
}

async function loadNoisy() {
  const res = await api("/api/alerts/noisy");
  const kept = keepUntil();
  const shown = res.alerts.filter((g) => !(kept[g.sid + "|" + (g.mac || "")] > Date.now()));
  fill("#noisy", shown.map((g) => {
    const who = g.mac ? hostCell(devName(g) + " · " + g.ip, "")
                      : el("span", "every device (packet-level event)");
    const btns = el("span", null, "btns");
    const ex = el("button", "Explain", "small");
    ex.addEventListener("click", () => aiRun("/api/ai/explain-alert", { id: g.last_id }, "Alert: " + g.signature, ex));
    btns.append(ex);
    if (g.options.includes("limit")) {
      const b = el("button", "Limit…", "small ghost");
      b.title = "At most one alert per hour per device, for 30 days";
      b.addEventListener("click", () => tuneRule(g, "limit"));
      btns.append(b);
    }
    if (g.options.includes("suppress")) {
      const b = el("button", g.mac ? "Suppress for this device…" : "Suppress…", "small ghost");
      b.title = "Stop recording this alert" + (g.mac ? " for this device" : "") + ", for 30 days";
      b.addEventListener("click", () => tuneRule(g, "suppress"));
      btns.append(b);
    }
    const keep = el("button", "Keep", "small ghost");
    keep.title = "Leave it as is; hide this row for 7 days (this browser)";
    keep.addEventListener("click", () => { keepRow(g.sid + "|" + (g.mac || "")); loadNoisy(); });
    btns.append(keep);
    return [g.count_24h, g.count_1h, sevCell(g.severity), g.signature, who, btns];
  }), "Nothing noisy right now (threshold: " + res.per_day + " a day or " + res.per_hour +
      " an hour for one alert on one device).");
}

async function manualRule(type) {
  if (!currentDevice) return;
  try {
    await aiPost("/api/rules/manual", { type, mac: currentDevice.mac });
    await loadRules();
    $("#rules").scrollIntoView({ behavior: "smooth", block: "start" });
  } catch (e) {
    $("#rule-ai").replaceChildren(el("div", "Could not propose: " + e.message, "ai-warn"));
    $("#rules").scrollIntoView({ behavior: "smooth", block: "start" });
  }
}
// ---------------- Rename (0.11) ----------------
function closeRename() { $("#rename-box").classList.add("hidden"); $("#rename-msg").textContent = ""; }
$("#dev-rename").addEventListener("click", () => {
  if (!currentDevice) return;
  $("#rename-name").value = currentDevice.name || "";
  $("#rename-name").placeholder = currentDevice.hostname || "e.g. Living room TV";
  $("#rename-pin").value = "";
  $("#rename-clear").classList.toggle("hidden", !currentDevice.name);
  $("#rename-box").classList.remove("hidden");
  $("#rename-name").focus();
});
$("#rename-cancel").addEventListener("click", closeRename);
async function saveName(name) {
  const msg = $("#rename-msg");
  msg.className = "rule-msg"; msg.textContent = "Saving…";
  try {
    await aiPost("/api/devices/name", { mac: currentDevice.mac, name, pin: $("#rename-pin").value });
    msg.textContent = "Saved. It shows everywhere within a few seconds.";
    $("#rename-pin").value = "";
    setTimeout(() => { if (currentDevice) showDevice(currentDevice.mac); loadDevices(); }, 3000);
  } catch (e) {
    msg.className = "rule-msg err"; msg.textContent = e.message;
  }
}
$("#rename-box").addEventListener("submit", (ev) => { ev.preventDefault(); saveName($("#rename-name").value.trim()); });
$("#rename-clear").addEventListener("click", () => saveName(""));

$("#dev-noinet").addEventListener("click", () => manualRule("block_device_internet"));
$("#dev-quarantine").addEventListener("click", () => manualRule("quarantine_device"));
$("#dev-untrust").addEventListener("click", () => manualRule("untrust_device"));

refresh();
setInterval(refresh, 15000);
