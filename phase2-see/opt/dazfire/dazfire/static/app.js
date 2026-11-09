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

async function api(path) {
  const r = await fetch(path, { cache: "no-store" });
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

function segBadge(seg) { return el("span", seg || "?", "seg " + (seg || "")); }

function hostCell(name, flags) {
  const span = el("span");
  span.append(el("span", name || "(no hostname)"));
  for (const f of (flags || "").split(",").filter(Boolean)) {
    span.append(el("span", f.replace(/_/g, " "), "flag"));
  }
  return span;
}

function sevCell(s) { return el("span", s ?? "—", "sev" + (s || 3)); }
function mono(t) { return el("span", t, "mono"); }

async function loadTiles() {
  const s = await api("/api/summary");
  const tiles = [
    ["Devices", s.devices], ["Active (15 min)", s.devices_active], ["New (24h)", s.devices_new_24h],
    ["Flagged hostnames", s.devices_flagged, s.devices_flagged ? "warn" : ""],
    ["IDS alerts (24h)", s.alerts_24h, s.alerts_24h ? "alert" : ""],
    ["Firewall blocks (24h)", s.fw_drops_24h, s.fw_drops_24h ? "warn" : ""],
    ["Connections (24h)", s.flows_24h], ["DNS lookups (24h)", s.dns_24h], ["NXDOMAIN (24h)", s.dns_nx_24h],
  ];
  $("#tiles").replaceChildren(...tiles.map(([l, v, cls]) => {
    const t = el("div", null, "tile " + (cls || ""));
    t.append(el("div", v, "v"), el("div", l, "l"));
    return t;
  }));
}

async function loadDevices() {
  const devs = await api("/api/devices");
  const trs = fill("#devices", devs.map((d) => [
    segBadge(d.segment), mono(d.ip), hostCell(d.hostname, d.hostname_flags), mono(d.mac),
    d.flows, fmtBytes(d.bytes_out), fmtBytes(d.bytes_in), ago(d.first_seen), ago(d.last_seen),
  ]), "No devices yet: they appear after their first DHCP lease or connection.");
  trs.forEach((tr, i) => tr.addEventListener("click", () => showDevice(devs[i].mac)));
}

async function showDevice(mac) {
  const d = await api("/api/device?mac=" + encodeURIComponent(mac));
  $("#detail").classList.remove("hidden");
  $("#detail-title").textContent =
    "Device " + (d.device.hostname || "(no hostname)") + " · " + d.device.ip + " · " + d.device.mac;
  fill("#d-dest", d.top_destinations.map((r) => [mono(r.dst_ip), r.dst_port, r.service || r.proto, r.flows, fmtBytes(r.bytes)]));
  fill("#d-dns", d.dns.map((r) => [mono(r.query), r.rcode, r.n]));
  fill("#d-alerts", d.alerts.map((r) => [clock(r.ts), r.signature, sevCell(r.severity)]), "No alerts");
  fill("#d-fw", d.fw_drops.map((r) => [clock(r.ts), r.prefix, mono(r.dst_ip + (r.dst_port ? ":" + r.dst_port : "")), r.proto]), "No blocks");
  $("#detail").scrollIntoView({ behavior: "smooth", block: "start" });
}

async function loadTables() {
  const [alerts, fw, dns, dest] = await Promise.all([
    api("/api/alerts?limit=50"), api("/api/fw?limit=50"), api("/api/dns/top"), api("/api/destinations"),
  ]);
  fill("#alerts", alerts.map((a) => [clock(a.ts), sevCell(a.severity), a.signature,
    mono(a.src_ip + (a.src_port ? ":" + a.src_port : "")), mono(a.dst_ip + (a.dst_port ? ":" + a.dst_port : ""))]), "No alerts");
  fill("#fw", fw.map((f) => [clock(f.ts), f.prefix,
    mono((f.hostname ? f.hostname + " " : "") + f.src_ip), mono(f.dst_ip + (f.dst_port ? ":" + f.dst_port : "")), f.proto]), "No blocks");
  fill("#dns", dns.map((q) => [mono(q.query), q.n, q.nx || 0, q.clients]));
  fill("#dest", dest.map((r) => [mono(r.dst_ip), r.dst_port, r.service || r.proto, r.devices, fmtBytes(r.bytes)]));
}

async function refresh() {
  try {
    await Promise.all([loadTiles(), loadDevices(), loadTables()]);
    $("#updated").textContent = "Updated " + new Date().toLocaleTimeString();
  } catch (e) {
    $("#updated").textContent = "Update failed: " + e.message;
  }
}

refresh();
setInterval(refresh, 15000);
