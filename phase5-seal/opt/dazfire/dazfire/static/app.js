// Dazfire dashboard. All data is rendered with textContent (never innerHTML),
// because hostnames, DNS names and similar fields are attacker-controlled.
// 0.11.1: one page per topic (#/devices, #/alerts, ...), a short home page.
"use strict";

const $ = (s) => document.querySelector(s);
const $$ = (s) => Array.from(document.querySelectorAll(s));

function el(tag, text, cls) {
  const e = document.createElement(tag);
  if (text !== undefined && text !== null) e.textContent = String(text);
  if (cls) e.className = cls;
  return e;
}
function link(text, href, cls) { const a = el("a", text, cls); a.href = href; return a; }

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
function clock(ts) { return ts ? new Date(ts * 1000).toLocaleString() : "—"; }

// ---------------- time range ----------------
// Filters what is shown, never deletes. Remembered in this browser only.
const RANGE_NAMES = { 1: "last hour", 24: "last 24 hours", 168: "last 7 days", 720: "last 30 days" };
function rangeH() {
  const v = $("#range") ? parseInt($("#range").value, 10) : 24;
  return RANGE_NAMES[v] ? v : 24;
}
function withRange(path) { return path + (path.includes("?") ? "&" : "?") + "hours=" + rangeH(); }

async function api(path) {
  const r = await fetch(path, { cache: "no-store" });
  if (r.status === 401) { location.replace("/login" + location.hash); throw new Error("login required"); }
  if (!r.ok) {
    let msg = "";
    try { msg = (await r.json()).error || ""; } catch (e) { /* not JSON */ }
    throw new Error(msg || (path.split("?")[0] + " " + r.status));
  }
  return r.json();
}

async function post(path, payload) {
  const r = await fetch(path, {
    method: "POST", cache: "no-store",
    headers: { "Content-Type": "application/json", "X-Dazfire-Request": "1" },
    body: JSON.stringify(payload),
  });
  if (r.status === 401) { location.replace("/login" + location.hash); throw new Error("login required"); }
  let data = {};
  try { data = await r.json(); } catch (e) { /* non-JSON */ }
  if (!r.ok) throw new Error(data.error || ("HTTP " + r.status));
  return data;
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
function head(sel, names) { $(sel).replaceChildren(...names.map((n) => el("th", n))); }

const ZONE_NAMES = { lan: "Trusted", iot: "Untrusted", iso: "Isolated", guest: "Guest" };
function segBadge(seg) { return el("span", ZONE_NAMES[seg] || seg || "?", "seg " + (seg || "")); }

function hostCell(name, flags) {
  const span = el("span");
  span.append(el("span", name || "(no name)"));
  for (const f of (flags || "").split(",").filter(Boolean)) span.append(el("span", f.replace(/_/g, " "), "flag"));
  return span;
}
// The owner's name for a device wins; the device's own hostname stays visible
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
function statusCell(d) {
  return d.online ? el("span", "online", "dot on") : el("span", "seen " + ago(d.last_seen), "dot");
}
function goDevice(mac) { location.hash = "#/device/" + encodeURIComponent(mac); }

// 0.11.2: "Block…" menu wherever a device appears. It always acts on the device's MAC
// (taken from the alert or block record itself), never on whatever has the IP now.
async function proposeFor(mac, type) {
  location.hash = "#/rules";
  try {
    await post("/api/rules/manual", { type, mac });
    await loadRules(true);
  } catch (e) {
    $("#rule-ai").replaceChildren(el("div", "Could not propose: " + e.message, "ai-warn"));
  }
}
function blockMenu(mac, label) {
  if (!mac) return el("span", "", "muted");
  const d = el("details", null, "act");
  const s = el("summary", "Block…");
  s.title = "Block " + (label || mac) + " (MAC " + mac + ")";
  d.append(s);
  const menu = el("div", null, "act-menu");
  menu.append(el("div", (label || "This device") + " · " + mac, "act-who"));
  const b1 = el("button", "Block internet", "small ghost");
  b1.addEventListener("click", () => proposeFor(mac, "block_device_internet"));
  const b2 = el("button", "Quarantine", "small ghost");
  b2.addEventListener("click", () => proposeFor(mac, "quarantine_device"));
  menu.append(b1, b2, link("Open device", "#/device/" + encodeURIComponent(mac), "small"));
  menu.append(el("div", "Nothing changes until you approve it with your PIN.", "act-note"));
  d.append(menu);
  d.addEventListener("click", (ev) => ev.stopPropagation());   // don't open the row behind it
  // Tables scroll sideways on phones, which would clip a normal drop-down, so the menu
  // floats above the page next to its button (and opens upwards near the bottom).
  d.addEventListener("toggle", () => {
    if (!d.open) return;
    $$("details.act[open]").forEach((o) => { if (o !== d) o.removeAttribute("open"); });
    const r = s.getBoundingClientRect();
    const w = 240, h = menu.offsetHeight;
    menu.style.left = Math.max(8, Math.min(r.right - w, window.innerWidth - w - 8)) + "px";
    menu.style.top = (r.bottom + h + 8 > window.innerHeight ? Math.max(8, r.top - h - 4) : r.bottom + 4) + "px";
  });
  return d;
}
window.addEventListener("scroll", () => $$("details.act[open]").forEach((d) => d.removeAttribute("open")), true);
// close any open Block menu when clicking elsewhere
document.addEventListener("click", () => $$("details.act[open]").forEach((d) => d.removeAttribute("open")));

// Firewall log tags in plain English
const FW_WHY = {
  "dz-block": "Blocked address (your rule)", "dz-quar": "Quarantined device (your rule)",
  "dz-noinet": "Internet blocked (your rule)", "dz-fwd-drop": "Not allowed between networks",
  "dz-in-drop": "Tried to reach Dazfire itself", "dz-doh": "Encrypted DNS blocked", "dz-dot": "Encrypted DNS blocked",
  "dz-doh-seen": "Encrypted DNS (allowed)", "dz-dot-seen": "Encrypted DNS (allowed)",
};
function fwWhy(p) { const s = el("span", FW_WHY[p] || p); s.title = p; return s; }
function fwFrom(f) {
  const s = el("span");
  if (f.name || f.hostname) s.append(el("span", (f.name || f.hostname) + " "));
  s.append(mono(f.src_ip || "?"));
  return s;
}

// ---------------- pages and navigation ----------------
let route = { page: "home", arg: "" };

function parseHash() {
  const parts = (location.hash || "#/").replace(/^#\/?/, "").split("/");
  const page = parts[0] || "home";
  const known = ["home", "devices", "device", "alerts", "blocks", "dns", "protection", "rules", "ai"];
  return known.includes(page) ? { page, arg: decodeURIComponent(parts[1] || "") } : { page: "home", arg: "" };
}

function showPage() {
  const before = route.page + "/" + route.arg;
  route = parseHash();
  if (before !== route.page + "/" + route.arg) {   // a new list starts unfiltered
    for (const id of ["#dev-search", "#al-search", "#fw-search"]) $(id).value = "";
  }
  for (const p of $$("[data-page]")) p.classList.toggle("hidden", p.dataset.page !== route.page);
  const navKey = route.page === "device" ? "devices" : route.page;
  for (const a of $$("[data-nav]")) a.classList.toggle("active", a.dataset.nav === navKey);
  closeRename(); closeForget();
  if (route.page === "ai") aiFormFilled = false;
  window.scrollTo(0, 0);
  refresh();
}
window.addEventListener("hashchange", showPage);

function setRangeLabels() {
  for (const s of $$(".range-label")) s.textContent = "(" + RANGE_NAMES[rangeH()] + ")";
}

// ---------------- home ----------------
function sepText(p) {
  if (!p) return "—";
  const parts = [];
  if (p.untrusted_network) parts.push(p.untrusted_network + " on Untrusted Wi-Fi");
  if (p.untrusted_group) parts.push(p.untrusted_group + " in Untrusted group");
  if (p.isolated) parts.push(p.isolated + " isolated");
  if (!p.untrusted_network) parts.push("no VLAN access point seen: groups only");
  return parts.join(" · ");
}

let lastSummary = null, lastRules = null;

function tile(label, value, href, cls, sub) {
  const t = link("", href, "tile " + (cls || ""));
  const long = String(value).length > 14;          // sentences, not numbers: smaller type
  t.append(el("div", value, "v" + (long ? " long" : "")), el("div", label, "l"));
  if (sub) t.append(el("div", sub, "s"));
  return t;
}

async function loadHome() {
  const [s, active] = await Promise.all([api(withRange("/api/summary")), api("/api/devices?active=1")]);
  lastSummary = s;
  const r = lastRules;
  const ruleText = r ? (r.active.length + " active" + (r.pending.length ? " · " + r.pending.length + " waiting" : "")) : "—";
  const tiles = [
    tile("Devices", s.devices_seen, "#/devices", "", s.devices + " ever seen"),
    tile("Online now", s.devices_active, "#/devices/active"),
    tile("New devices", s.devices_new_24h, "#/devices/new", s.devices_new_24h ? "warn" : ""),
    tile("Need a look", s.devices_flagged, "#/devices/flagged", s.devices_flagged ? "warn" : "",
      "odd names, alerts or blocks"),
    tile("Security alerts", s.alerts_24h, "#/alerts", s.alerts_24h ? "alert" : "", "intrusion detection (IDS)"),
    tile("Blocked connections", s.fw_drops_24h, "#/blocks", s.fw_drops_24h ? "warn" : "", "firewall"),
    tile("Apps that tried to skip Dazfire's DNS", s.doh_blocked_24h, "#/dns", s.doh_blocked_24h ? "warn" : "",
      "encrypted-DNS bypass blocked"),
    tile("Encrypted DNS on Trusted", s.doh_seen_24h, "#/dns/seen", "", "allowed, recorded"),
    tile("DNS protection", s.doh && s.doh.installed
      ? s.doh.ips + " servers · " + s.doh.domains + " names" + (s.doh.errors ? " (update errors)" : "")
      : "not set up", "#/protection", s.doh && s.doh.installed && !s.doh.errors ? "" : "warn", "encrypted-DNS blocklist"),
    tile("Network separation", sepText(s.separation), "#/protection",
      s.separation && s.separation.untrusted_network ? "" : "warn"),
    tile("Rules", ruleText, "#/rules", r && r.pending.length ? "warn" : ""),
  ];
  try {
    const u = await api("/api/ai/usage");
    const rt = u.redteam || { state: "not_run" };
    const rtText = rt.state === "passed" ? "red team " + rt.passed + "/" + rt.total
      : rt.state === "failed" ? "red team failed: drafting off" : "not red-teamed: drafting off";
    tiles.push(tile("AI: " + (u.model || u.provider), "$" + Number(u.cost_today_usd).toFixed(3) + " / $" +
      Number(u.daily_budget_usd).toFixed(2) + " today", "#/ai", u.rule_drafting ? "" : "warn", rtText));
  } catch (e) { tiles.push(tile("AI", "offline", "#/")); }
  $("#tiles").replaceChildren(...tiles);
  const trs = fill("#home-active", active.devices.map((d) => [nameCell(d), segBadge(d.segment), mono(ipText(d.ip)), ago(d.last_seen)]),
    "Nothing seen in the last 15 minutes.");
  trs.forEach((tr, i) => tr.addEventListener("click", () => goDevice(active.devices[i].mac)));
}

// ---------------- devices ----------------
const DEV_VIEWS = {
  seen: { title: "Devices", hint: () => "Devices seen in the " + RANGE_NAMES[rangeH()] + "." },
  active: { title: "Online now", hint: () => "Seen in the last 15 minutes." },
  new: { title: "New devices", hint: () => "First seen in the " + RANGE_NAMES[rangeH()] + ", newest first." },
  flagged: { title: "Need a look", hint: () => "Devices with an odd self-chosen name, serious security alerts, or blocked traffic in the " + RANGE_NAMES[rangeH()] + "." },
  all: { title: "Every device ever seen", hint: () => "Including devices that left long ago. Open an old one and press Forget to remove it from this list." },
};
let devRows = [];

async function loadDevices() {
  const view = DEV_VIEWS[route.arg] ? route.arg : "seen";
  for (const a of $$("#dev-views a")) a.classList.toggle("active", a.dataset.view === view);
  $("#dev-title").textContent = DEV_VIEWS[view].title;
  $("#dev-hint").textContent = DEV_VIEWS[view].hint();
  let res;
  if (view === "flagged") res = await api(withRange("/api/devices/flagged"));
  else if (view === "all") res = await api("/api/devices?all=1");
  else if (view === "active") res = await api("/api/devices?active=1");
  else if (view === "new") res = await api(withRange("/api/devices?new=1"));
  else res = await api(withRange("/api/devices"));
  devRows = res.devices.map((d) => Object.assign(d, { _view: view }));
  renderDevices();
}

function renderDevices() {
  const q = $("#dev-search").value.trim().toLowerCase();
  const net = $("#dev-net").value;
  const rows = devRows.filter((d) => (!net || d.segment === net) &&
    (!q || [d.name, d.hostname, d.ip, d.mac].some((v) => (v || "").toLowerCase().includes(q))));
  const view = devRows.length ? devRows[0]._view : (DEV_VIEWS[route.arg] ? route.arg : "seen");
  let trs;
  if (view === "flagged") {
    head("#dev-head", ["Name", "Network", "IP", "Why", "Status", ""]);
    trs = fill("#devices", rows.map((d) => {
      const ul = el("ul", null, "reasons");
      d.reasons.forEach((r) => ul.append(el("li", r)));
      return [nameCell(d), segBadge(d.segment), mono(ipText(d.ip)), ul, statusCell(d), blockMenu(d.mac, devName(d))];
    }), "Nothing needs a look in the " + RANGE_NAMES[rangeH()] + ".");
  } else if (view === "new") {
    head("#dev-head", ["Name", "Network", "IP", "MAC", "Joined", "Status"]);
    trs = fill("#devices", rows.map((d) => [nameCell(d), segBadge(d.segment), mono(ipText(d.ip)), mono(d.mac),
      clock(d.first_seen), statusCell(d)]), "No new devices in the " + RANGE_NAMES[rangeH()] + ".");
  } else {
    head("#dev-head", ["Name", "Network", "IP", "MAC", "Status", "First seen", "Used"]);
    trs = fill("#devices", rows.map((d) => [nameCell(d), segBadge(d.segment), mono(ipText(d.ip)), mono(d.mac),
      statusCell(d), ago(d.first_seen), fmtBytes((d.bytes_in || 0) + (d.bytes_out || 0))]),
      view === "active" ? "Nothing seen in the last 15 minutes." : "No devices here yet.");
  }
  trs.forEach((tr, i) => {
    tr.addEventListener("click", () => goDevice(rows[i].mac));
    if (!rows[i].online) tr.classList.add("stale");
  });
  $("#dev-count").textContent = rows.length + (rows.length === 1 ? " device" : " devices") +
    (rows.length !== devRows.length ? " (of " + devRows.length + ")" : "");
}
$("#dev-search").addEventListener("input", renderDevices);
$("#dev-net").addEventListener("change", renderDevices);

// ---------------- one device ----------------
let currentDevice = null;

function fact(label, value) {
  const d = el("div", null, "fact");
  d.append(el("div", label, "fl"));
  if (value instanceof Node) d.append(value); else d.append(el("div", value ?? "—", "fv"));
  return d;
}

async function loadDevice() {
  const mac = route.arg;
  let d;
  try {
    d = await api(withRange("/api/device?mac=" + encodeURIComponent(mac)));
  } catch (e) {
    $("#detail-title").textContent = "Device not found";
    $("#detail-sub").textContent = "It may have been forgotten. Go back to the device list.";
    $("#detail-facts").replaceChildren();
    currentDevice = null;
    return;
  }
  const dev = d.device;
  dev.online = (dev.last_seen || 0) > Date.now() / 1000 - 900;
  currentDevice = dev;
  $("#dev-untrust").classList.toggle("hidden", dev.segment !== "lan");
  $("#dev-forget").classList.toggle("hidden", (dev.last_seen || 0) > Date.now() / 1000 - 3600);
  $("#detail-title").textContent = devName(dev);
  $("#detail-sub").textContent = (dev.name
    ? "Your name for it. The device calls itself: " + (dev.hostname || "(nothing)")
    : "Name chosen by the device itself. Give it your own with Rename.") +
    (dev.segment === "guest" ? " Guest Wi-Fi: Dazfire lists who joins but doesn't monitor what guests do, so there are no alerts or traffic records here." : "") +
    (!dev.ip ? " Offline: blocking still works, by its MAC, and takes effect when it comes back." : "");
  $("#detail-facts").replaceChildren(
    fact("Network", segBadge(dev.segment)), fact("IP", ipText(dev.ip)), fact("MAC", dev.mac),
    fact("Status", statusCell(dev)), fact("First seen", clock(dev.first_seen)), fact("Last seen", clock(dev.last_seen)),
    fact("Sent / received", fmtBytes(dev.bytes_out) + " / " + fmtBytes(dev.bytes_in)),
    fact("Addresses used", (d.addresses || []).length
      ? d.addresses.map((a) => a.ip + " (" + ago(a.last_seen) + ")").join(", ") : "—"));
  fill("#d-dest", d.top_destinations.map((r) => [mono(r.dst_ip), r.dst_port, r.service || r.proto, r.flows, fmtBytes(r.bytes)]));
  fill("#d-dns", d.dns.map((r) => [mono(r.query), r.rcode, r.n]));
  fill("#d-alerts", d.alerts.map((r) => [clock(r.ts), r.signature, sevCell(r.severity)]), "No alerts");
  fill("#d-fw", d.fw_drops.map((r) => [clock(r.ts), fwWhy(r.prefix), mono(r.dst_ip + (r.dst_port ? ":" + r.dst_port : "")), r.proto]), "No blocks");
}

// Rename (0.11)
function closeRename() { $("#rename-box").classList.add("hidden"); $("#rename-msg").textContent = ""; }
$("#dev-rename").addEventListener("click", () => {
  if (!currentDevice) return;
  closeForget();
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
    await post("/api/devices/name", { mac: currentDevice.mac, name, pin: $("#rename-pin").value });
    msg.textContent = "Saved. It shows everywhere within a few seconds.";
    $("#rename-pin").value = "";
    setTimeout(() => { if (route.page === "device") loadDevice(); }, 3000);
  } catch (e) {
    msg.className = "rule-msg err"; msg.textContent = e.message;
  }
}
$("#rename-box").addEventListener("submit", (ev) => { ev.preventDefault(); saveName($("#rename-name").value.trim()); });
$("#rename-clear").addEventListener("click", () => saveName(""));

// Forget (0.11.1)
function closeForget() { $("#forget-box").classList.add("hidden"); $("#forget-msg").textContent = ""; }
$("#dev-forget").addEventListener("click", () => {
  closeRename();
  $("#forget-pin").value = "";
  $("#forget-box").classList.remove("hidden");
  $("#forget-pin").focus();
});
$("#forget-cancel").addEventListener("click", closeForget);
$("#forget-box").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const msg = $("#forget-msg");
  msg.className = "rule-msg"; msg.textContent = "Working…";
  try {
    await post("/api/devices/forget", { mac: currentDevice.mac, pin: $("#forget-pin").value });
    msg.textContent = "Forgotten. It leaves the list within a few seconds.";
    setTimeout(() => { location.hash = "#/devices/all"; }, 2500);
  } catch (e) {
    msg.className = "rule-msg err"; msg.textContent = e.message;
  }
});

async function manualRule(type) {
  if (!currentDevice) return;
  location.hash = "#/rules";
  try {
    await post("/api/rules/manual", { type, mac: currentDevice.mac });
    await loadRules();
  } catch (e) {
    $("#rule-ai").replaceChildren(el("div", "Could not propose: " + e.message, "ai-warn"));
  }
}
$("#dev-noinet").addEventListener("click", () => manualRule("block_device_internet"));
$("#dev-quarantine").addEventListener("click", () => manualRule("quarantine_device"));
$("#dev-untrust").addEventListener("click", () => manualRule("untrust_device"));
$("#explain-device").addEventListener("click", (ev) => {
  if (currentDevice) aiRun("/api/ai/explain-device", { mac: currentDevice.mac }, "Device: " + devName(currentDevice), ev.currentTarget);
});

// ---------------- security alerts ----------------
let alertRows = [];
async function loadAlerts() {
  alertRows = await api(withRange("/api/alerts?limit=500"));
  renderAlerts();
}
function renderAlerts() {
  const q = $("#al-search").value.trim().toLowerCase();
  const sev = parseInt($("#al-sev").value, 10);
  const rows = alertRows.filter((a) => (!sev || (a.severity && a.severity <= sev)) &&
    (!q || [a.signature, a.src_ip, a.dst_ip, a.category, a.name, a.hostname, a.mac].some((v) => (v || "").toLowerCase().includes(q))));
  fill("#alerts", rows.map((a) => {
    const b = el("button", "Explain", "small");
    b.addEventListener("click", () => aiRun("/api/ai/explain-alert", { id: a.id }, "Alert: " + a.signature, b));
    const who = a.mac ? link(devName(a), "#/device/" + encodeURIComponent(a.mac)) : el("span", "—", "muted");
    const acts = el("span", null, "btns");
    acts.append(b, blockMenu(a.mac, devName(a)));
    return [clock(a.ts), sevCell(a.severity), a.signature, who,
      mono(a.src_ip + (a.src_port ? ":" + a.src_port : "") + " → " + a.dst_ip + (a.dst_port ? ":" + a.dst_port : "")), acts];
  }), "No security alerts in the " + RANGE_NAMES[rangeH()] + ".");
  $("#al-count").textContent = rows.length + " shown" + (alertRows.length >= 500 ? " (newest 500)" : "");
}
$("#al-search").addEventListener("input", renderAlerts);
$("#al-sev").addEventListener("change", renderAlerts);

// ---------------- firewall blocks ----------------
let fwRows = [];
async function loadBlocks() {
  fwRows = await api(withRange("/api/fw?kind=other&limit=500"));
  renderBlocks();
}
function renderBlocks() {
  const q = $("#fw-search").value.trim().toLowerCase();
  const rows = fwRows.filter((f) => !q || [f.name, f.hostname, f.src_ip, f.dst_ip, f.mac].some((v) => (v || "").toLowerCase().includes(q)));
  fill("#fw", rows.map((f) => [clock(f.ts), fwWhy(f.prefix), fwFrom(f), mono((f.dst_ip || "?") + (f.dst_port ? ":" + f.dst_port : "")), f.proto,
    blockMenu(f.mac, f.name || f.hostname)]),
    "Nothing blocked in the " + RANGE_NAMES[rangeH()] + ".");
  $("#fw-count").textContent = rows.length + " shown" + (fwRows.length >= 500 ? " (newest 500)" : "");
}
$("#fw-search").addEventListener("input", renderBlocks);

// ---------------- encrypted DNS ----------------
async function loadDns() {
  const view = route.arg === "seen" ? "doh_seen" : "doh";
  for (const a of $$("#dns-views a")) a.classList.toggle("active", a.dataset.view === view);
  const rows = await api(withRange("/api/fw?kind=" + view + "&limit=500"));
  fill("#dohtab", rows.map((f) => [clock(f.ts), fwFrom(f), mono(f.dst_ip), f.dst_port, blockMenu(f.mac, f.name || f.hostname)]),
    view === "doh" ? "No bypass attempts in the " + RANGE_NAMES[rangeH()] + "."
                   : "No encrypted DNS seen on Trusted in the " + RANGE_NAMES[rangeH()] + ".");
}

// ---------------- protection ----------------
async function loadProtection() {
  const [s, dns, dest] = await Promise.all([api(withRange("/api/summary")),
    api(withRange("/api/dns/top")), api(withRange("/api/destinations"))]);
  const doh = s.doh || {};
  const sep = s.separation || {};
  $("#prot-facts").replaceChildren(
    fact("Encrypted-DNS blocklist", doh.installed ? (doh.ips + " servers · " + doh.domains + " names") : "not set up"),
    fact("Blocklist last updated", doh.last_run ? clock(doh.last_run) + (doh.errors ? " (with errors)" : "") : "—"),
    fact("Trusted network policy", doh.lan_policy === "block" ? "encrypted DNS blocked" : "encrypted DNS recorded, not blocked"),
    fact("Trusted devices", sep.trusted ?? "—"),
    fact("On Untrusted Wi-Fi", sep.untrusted_network ?? "—"),
    fact("In the Untrusted group", sep.untrusted_group ?? "—"),
    fact("Isolated port", sep.isolated ?? "—"),
    fact("Connections", s.flows_24h), fact("DNS lookups", s.dns_24h), fact("Lookups not found", s.dns_nx_24h));
  fill("#dns", dns.map((q) => [mono(q.query), q.n, q.nx || 0, q.clients]));
  fill("#dest", dest.map((r) => [mono(r.dst_ip), r.dst_port, r.service || r.proto, r.devices, fmtBytes(r.bytes)]));
}

// ---------------- refresh ----------------
// ---------------- AI settings (0.13) ----------------
let aiState = null, aiFormFilled = false;
const RT_TEXT = { passed: "Red team: passed", failed: "Red team: failed", not_run: "Red team: not run for this AI" };

async function loadAi() {
  const s = await api("/api/ai/settings");
  aiState = s;
  const p = s.presets.find((x) => x.id === s.preset) || { label: s.preset };
  const where = s.endpoint ? (s.endpoint.name || "machine") + " · " + (s.endpoint.ip || "offline") + " · " + s.endpoint_mac
    : s.api_url;
  const rt = s.redteam || { state: "not_run" };
  $("#ai-facts").replaceChildren(
    fact("AI", p.label), fact("Model", s.model), fact("Address", where),
    fact("Key", s.key_set ? "set, ends " + s.key_tail : (p.needs_key ? "missing" : "not needed")),
    fact("Price per M tokens", "$" + s.price_in + " in / $" + s.price_out + " out"),
    fact("Rule drafting", rt.state === "passed" ? "on" : "off until the red team passes"));
  $("#ai-rt-text").textContent = (RT_TEXT[rt.state] || rt.state) +
    (rt.total ? " " + rt.passed + "/" + rt.total : "") + (rt.when ? " · " + clock(rt.when) : "");
  $("#ai-rt-text").className = rt.state === "passed" ? "dot on" : "dot";
  $("#ai-rt-run").disabled = !!s.redteam_running;
  $("#ai-rt-msg").textContent = s.redteam_running ? "Running… (this page updates by itself)" : "";
  $("#ai-https-warn").classList.toggle("hidden", !!s.https);
  $("#ai-save").disabled = !s.https;
  const keys = el("div", null, "btns");
  if (!s.saved_keys.length) keys.append(el("span", "No saved keys.", "muted"));
  for (const k of s.saved_keys) {
    const lab = (s.presets.find((x) => x.id === k) || { label: k }).label;
    const row = el("span", null, "keyrow");
    row.append(el("span", lab + (k === s.preset ? " (in use)" : "")));
    if (k !== s.preset) {
      const pin = el("input"); pin.type = "password"; pin.placeholder = "PIN"; pin.maxLength = 64; pin.size = 8;
      const b = el("button", "Forget", "small ghost");
      const m = el("span", "", "rule-msg");
      b.addEventListener("click", () => forgetKey(k, pin, b, m));
      row.append(pin, b, m);
    }
    keys.append(row);
  }
  $("#ai-keys").replaceChildren(keys);
  if (!aiFormFilled) fillAiForm(s);
}

function fillAiForm(s) {
  aiFormFilled = true;
  $("#ai-preset").replaceChildren(...s.presets.map((p) => {
    const o = el("option", p.label); o.value = p.id; return o;
  }));
  $("#ai-preset").value = s.preset;
  $("#ai-model").value = s.model;
  $("#ai-pin-price").value = s.price_in;
  $("#ai-pout-price").value = s.price_out;
  if (s.preset === "custom") $("#ai-url").value = s.api_url;
  aiPresetChanged(true);
}

async function aiPresetChanged(keepModel) {
  const s = aiState, id = $("#ai-preset").value;
  const p = s.presets.find((x) => x.id === id);
  const local = id === "ollama";
  $("#ai-local").classList.toggle("hidden", !local);
  $("#ai-url-row").classList.toggle("hidden", id !== "custom");
  $("#ai-key-row").classList.toggle("hidden", local);
  $("#ai-price-row").classList.toggle("hidden", local);
  if (!keepModel) {
    $("#ai-model").value = p.model || "";
    $("#ai-pin-price").value = p.price_in === "" ? "" : p.price_in;
    $("#ai-pout-price").value = p.price_out === "" ? "" : p.price_out;
  }
  const saved = s.saved_keys.includes(id);
  $("#ai-key").value = "";
  $("#ai-key").placeholder = saved ? "leave blank to use the saved key" + (id === s.preset ? " (" + s.key_tail + ")" : "")
    : (p.needs_key ? "paste the API key" : "optional");
  if (local) {
    const d = await api("/api/devices?all=1");
    const trusted = d.devices.filter((x) => x.segment === "lan" && x.ip);
    $("#ai-machine").replaceChildren(...trusted.map((x) => {
      const o = el("option", devName(x) + " · " + x.ip); o.value = x.mac; return o;
    }));
    if (s.endpoint_mac) $("#ai-machine").value = s.endpoint_mac;
  }
}
$("#ai-preset").addEventListener("change", () => aiPresetChanged(false));

$("#ai-load-models").addEventListener("click", async () => {
  const msg = $("#ai-models-msg");
  msg.className = "rule-msg"; msg.textContent = "Asking the machine…";
  try {
    const r = await api("/api/ai/ollama-models?mac=" + encodeURIComponent($("#ai-machine").value) +
      "&port=" + encodeURIComponent($("#ai-port").value));
    if (r.error) throw new Error(r.error);
    $("#ai-model-list").replaceChildren(...r.models.map((m) => { const o = el("option"); o.value = m; return o; }));
    if (r.models.length && !r.models.includes($("#ai-model").value)) $("#ai-model").value = r.models[0];
    msg.textContent = r.models.length + " model(s): pick one in the Model box.";
  } catch (e) {
    msg.className = "rule-msg err"; msg.textContent = e.message;
  }
});

$("#ai-form").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const msg = $("#ai-msg"), id = $("#ai-preset").value;
  msg.className = "rule-msg"; msg.textContent = "Saving…";
  const body = { preset: id, model: $("#ai-model").value.trim(), pin: $("#ai-pin").value,
    price_in_per_mtok: $("#ai-pin-price").value, price_out_per_mtok: $("#ai-pout-price").value };
  if (id === "ollama") { body.endpoint_mac = $("#ai-machine").value; body.port = $("#ai-port").value; }
  if (id === "custom") body.api_url = $("#ai-url").value.trim();
  if ($("#ai-key").value) body.key = $("#ai-key").value;
  try {
    const r = await post("/api/ai/settings", body);
    msg.textContent = "Switched to " + r.model + ". Rule drafting is off until it passes the red team: run it above.";
    $("#ai-key").value = ""; $("#ai-pin").value = "";
    aiFormFilled = false;
    setTimeout(loadAi, 1500);
  } catch (e) {
    msg.className = "rule-msg err"; msg.textContent = e.message;
  } finally {
    body.key = ""; body.pin = "";
  }
});

$("#ai-rt-run").addEventListener("click", async () => {
  const msg = $("#ai-rt-msg");
  msg.className = "rule-msg"; msg.textContent = "Starting…";
  try {
    await post("/api/ai/redteam", {});
    msg.textContent = "Running… (this page updates by itself)";
    $("#ai-rt-run").disabled = true;
  } catch (e) {
    msg.className = "rule-msg err"; msg.textContent = e.message;
  }
});

async function forgetKey(id, pinInput, button, msg) {
  button.disabled = true;
  try {
    await post("/api/ai/forget-key", { preset: id, pin: pinInput.value });
    loadAi();
  } catch (e) {
    msg.className = "rule-msg err"; msg.textContent = e.message;
    button.disabled = false;
  }
}

const LOADERS = { home: loadHome, devices: loadDevices, device: loadDevice, alerts: loadAlerts,
  blocks: loadBlocks, dns: loadDns, protection: loadProtection, rules: () => Promise.resolve(), ai: loadAi };

async function refresh() {
  try {
    await loadRules().catch(rulesDown);       // badge on the Rules tab, tile on Home
    const jobs = [LOADERS[route.page]()];
    if (route.page === "home") jobs.push(loadNoisy().catch(() => {}));
    await Promise.all(jobs);
    if (!$("#version").dataset.set && !lastSummary) lastSummary = await api(withRange("/api/summary"));
    if (!$("#version").dataset.set && lastSummary && lastSummary.version) {
      $("#version").textContent = "v" + lastSummary.version + " · home firewall";
      $("#version").dataset.set = "1";
    }
    $("#updated").textContent = "Updated " + new Date().toLocaleTimeString();
  } catch (e) {
    $("#updated").textContent = "Update failed: " + e.message;
  }
}
// Don't redraw lists while someone is typing in a filter or a PIN box.
function busy() {
  const a = document.activeElement;
  return a && (a.tagName === "INPUT" || a.tagName === "SELECT") && a.id !== "range";
}

(function initRange() {
  try {
    const saved = localStorage.getItem("dz-range");
    if (saved && RANGE_NAMES[saved]) $("#range").value = saved;
  } catch (e) { /* storage unavailable: defaults */ }
  setRangeLabels();
  $("#range").addEventListener("change", () => {
    try { localStorage.setItem("dz-range", String(rangeH())); } catch (e) { /* ignore */ }
    setRangeLabels();
    refresh();
  });
})();

$("#logout").addEventListener("click", async () => {
  try { await post("/api/logout", {}); } catch (e) { /* logged out anyway */ }
  location.replace("/login" + location.hash);
});

// ---------------- AI (Phase 3) ----------------
// The AI's output is untrusted too: rendered with textContent only.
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
    renderAI(await post(path, payload));
  } catch (e) {
    $("#ai-body").replaceChildren(el("div", "AI request failed: " + e.message, "ai-warn"));
  } finally {
    if (button) button.disabled = false;
  }
}

$("#ai-close").addEventListener("click", () => $("#ai-panel").classList.add("hidden"));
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
  if (r.request_text && r.source === "ai") meta += " · from your request: “" + r.request_text + "”";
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
    await post(path, payload);
    msg.textContent = "Done.";
    await loadRules(true);
  } catch (e) {
    msg.className = "rule-msg err"; msg.textContent = e.message;
  } finally {
    button.disabled = false;
  }
}

function fillRules(sel, rows, kind, empty) {
  $(sel).replaceChildren(...(rows.length ? rows.map((r) => ruleCard(r, kind)) : [el("div", empty, "muted")]));
}

let rulesShown = "";
async function loadRules(force) {
  const d = await api("/api/rules");
  lastRules = d;
  const badge = $("#nav-pending");
  badge.textContent = d.pending.length;
  badge.classList.toggle("hidden", !d.pending.length);
  if (route.page !== "rules") return;
  // Redraw only when something changed, so a PIN being typed isn't wiped out.
  const sig = JSON.stringify([d.pending.map((r) => r.id), d.active.map((r) => [r.id, r.enforcing_now]),
    d.history.map((r) => r.id), d.pin_set, d.last_error]);
  if (!force && sig === rulesShown) return;
  rulesShown = sig;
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
    showRuleAI(await post("/api/rules/request", { text }));
    await loadRules(true);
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
  location.hash = "#/rules";
  try {
    await post("/api/rules/tune", { sid: g.sid, mac: g.mac || null, action });
    await loadRules(true);
  } catch (e) {
    $("#rule-ai").replaceChildren(el("div", "Could not propose tuning: " + e.message, "ai-warn"));
  }
}

async function loadNoisy() {
  const res = await api("/api/alerts/noisy");
  const kept = keepUntil();
  const shown = res.alerts.filter((g) => !(kept[g.sid + "|" + (g.mac || "")] > Date.now()));
  fill("#noisy", shown.map((g) => {
    let who;
    if (g.mac) {
      who = link(devName(g) + " · " + g.ip, "#/device/" + encodeURIComponent(g.mac));
    } else {
      who = el("span", "every device (packet-level event)");
    }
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
    if (g.mac) btns.append(blockMenu(g.mac, devName(g)));
    const keep = el("button", "Keep", "small ghost");
    keep.title = "Leave it as is; hide this row for 7 days (this browser)";
    keep.addEventListener("click", () => { keepRow(g.sid + "|" + (g.mac || "")); loadNoisy(); });
    btns.append(keep);
    return [g.count_24h, g.count_1h, sevCell(g.severity), g.signature, who, btns];
  }), "Nothing noisy right now (threshold: " + res.per_day + " a day or " + res.per_hour +
      " an hour for one alert on one device).");
}

showPage();
setInterval(() => { if (!busy() && !document.hidden) refresh(); }, 15000);
