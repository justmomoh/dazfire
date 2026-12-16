"""
Dazfire dashboard + read-only JSON API (stdlib only).

Security posture:
  * read-only DB access (mode=ro); the only POSTs are AI requests, proxied to
    the dazfire-ai service over a Unix socket (this process never holds the key)
  * CSRF: POSTs require a custom header + JSON body (cross-site pages can't send these)
  * DNS rebinding: Host header must be an allowed name
  * runs as unprivileged user 'dazfire', bound to the LAN IP only
  * fixed route table, no file paths from the URL (no traversal)
  * strict CSP + nosniff; the frontend renders all data with textContent,
    so hostile hostnames/DNS names can't inject HTML or script (XSS)
  * (0.9) everything except the login page needs a session: see auth.py
"""
import http.client
import json
import logging
import os
import re
import socket
import ssl
import time
from contextlib import closing
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from . import __version__
from . import db
from .auth import Auth, LoginRefused, cookie_token
from .config import Config
from .enforce.rules import ENGINE_SIDS, tune_options

log = logging.getLogger("dazfire.web")
STATIC = Path(__file__).parent / "static"
FILES = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/app.js": ("app.js", "text/javascript; charset=utf-8"),
    "/style.css": ("style.css", "text/css; charset=utf-8"),
    "/login": ("login.html", "text/html; charset=utf-8"),
    "/login.js": ("login.js", "text/javascript; charset=utf-8"),
    "/manifest.webmanifest": ("manifest.webmanifest", "application/manifest+json"),
    "/icon.svg": ("icon.svg", "image/svg+xml"),
    "/icon-192.png": ("icon-192.png", "image/png"),
    "/icon-512.png": ("icon-512.png", "image/png"),
    "/apple-touch-icon.png": ("apple-touch-icon.png", "image/png"),
}
# Served without logging in: the login page and what it needs to render
PUBLIC = {"/login", "/login.js", "/style.css", "/manifest.webmanifest", "/icon.svg", "/icon-192.png",
          "/icon-512.png", "/apple-touch-icon.png"}
COOKIE = "dz_session={}; HttpOnly; SameSite=Strict; Path=/; Max-Age={}"
# Over HTTPS the cookie is also Secure: the browser never sends it over plain HTTP
COOKIE_TLS = COOKIE + "; Secure"
# Plain HTTP serves only these when HTTPS is on (so a phone can fetch the home CA
# before it trusts it); everything else is redirected to https://
PLAIN_OK = {"/ca.crt", "/trust"}
SECURITY_HEADERS = {
    "Content-Security-Policy": "default-src 'self'; script-src 'self'; style-src 'self'; "
                               "img-src 'self'; connect-src 'self'; frame-ancestors 'none'; "
                               "base-uri 'none'; form-action 'none'",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
    "Cross-Origin-Resource-Policy": "same-origin",
}
MAC_RE = re.compile(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$")


RANGES_H = (1, 24, 168, 720)
ACTIVE_S = 900                 # "Active now" = seen in the last 15 minutes
FW_KINDS = {                   # /api/fw?kind=
    "doh": ("dz-doh", "dz-dot"),               # encrypted-DNS bypass blocked
    "doh_seen": ("dz-doh-seen", "dz-dot-seen"),  # encrypted DNS seen on Trusted (allowed, logged)
}   # dashboard time range: 1 h, 24 h, 7 days, 30 days


def _since(qs, default=24):
    """Start of the dashboard's time range. Only filters what is shown: nothing is
    deleted (the collector's [retention] settings decide how long records are kept)."""
    try:
        h = int(qs.get("hours", [default])[0])
    except ValueError:
        h = default
    return time.time() - (h if h in RANGES_H else default) * 3600


def _limit(qs, default=100, maximum=500):
    try:
        return max(1, min(int(qs.get("limit", [default])[0]), maximum))
    except ValueError:
        return default


def _rows(cur):
    return [dict(r) for r in cur.fetchall()]


def doh_status(cfg):
    """Small, fixed-shape summary of /etc/dazfire/doh/status.json (written by root)."""
    try:
        with open(os.path.join(cfg.doh_state_dir, "status.json")) as f:
            st = json.load(f)
    except (OSError, ValueError):
        return {"installed": False}
    num = lambda v: v if isinstance(v, (int, float)) and not isinstance(v, bool) else 0
    return {
        "installed": True,
        "ips": num((st.get("ips") or {}).get("count")),
        "domains": num((st.get("domains") or {}).get("count")),
        "last_run": num(st.get("last_run")),
        "errors": len(st.get("last_errors") or []),
        "lan_policy": "block" if st.get("lan_policy") == "block" else "log",
    }


class Api:
    def __init__(self, cfg):
        self.cfg = cfg

    def conn(self):
        return closing(db.connect_ro(self.cfg.db))

    def summary(self, qs):
        """Home-page numbers. 0.11.1: they follow the dashboard's time range (?hours=)."""
        day = _since(qs)
        with self.conn() as c:
            one = lambda sql, *a: c.execute(sql, a).fetchone()[0]
            return {
                "generated": time.time(),
                "version": __version__,
                "hours": int(round((time.time() - day) / 3600)),
                "devices": one("SELECT COUNT(*) FROM devices"),
                "devices_seen": one("SELECT COUNT(*) FROM devices WHERE last_seen >= ?", day),
                "devices_active": one("SELECT COUNT(*) FROM devices WHERE last_seen > ?", time.time() - ACTIVE_S),
                "devices_new_24h": one("SELECT COUNT(*) FROM devices WHERE first_seen > ?", day),
                "devices_flagged": len(self.flagged(qs, c)),
                "alerts_24h": one("SELECT COUNT(*) FROM alerts WHERE ts > ?", day),
                "fw_drops_24h": one("SELECT COUNT(*) FROM fw_events WHERE ts > ? AND prefix NOT IN "
                                    "('dz-doh','dz-dot','dz-doh-seen','dz-dot-seen')", day),
                "flows_24h": one("SELECT COUNT(*) FROM flows WHERE ts > ?", day),
                "dns_24h": one("SELECT COUNT(*) FROM dns WHERE ts > ?", day),
                "dns_nx_24h": one("SELECT COUNT(*) FROM dns WHERE ts > ? AND rcode='NXDOMAIN'", day),
                "doh_blocked_24h": one("SELECT COUNT(*) FROM fw_events WHERE ts > ? "
                                       "AND prefix IN ('dz-doh','dz-dot')", day),
                "doh_seen_24h": one("SELECT COUNT(*) FROM fw_events WHERE ts > ? "
                                    "AND prefix IN ('dz-doh-seen','dz-dot-seen')", day),
                "doh": doh_status(self.cfg),
                "separation": self.separation(c),
            }

    def separation(self, c):
        """What the network is doing, observed rather than configured: devices on the
        Untrusted network (a VLAN access point is tagging), devices in the Untrusted
        group (by MAC, still on the Trusted network), and devices on the Isolated port."""
        out = {"untrusted_network": 0, "untrusted_group": 0, "isolated": 0, "trusted": 0}
        for ip, seg in c.execute("SELECT ip, segment FROM devices").fetchall():
            net = self.cfg.segment(ip)
            if net == "iot":
                out["untrusted_network"] += 1
            elif net == "iso":
                out["isolated"] += 1
            elif net == "lan":
                out["untrusted_group" if seg == "iot" else "trusted"] += 1
        return out

    def noisy(self, qs, tuned=()):
        """Alerts firing often for one device (or, for Suricata engine events, at all).
        Noise is not proof of harmlessness: the dashboard shows these with an
        Explain button, and tuning still needs the approval PIN."""
        now = time.time()
        with self.conn() as c:
            rows = c.execute(
                "SELECT signature_id, signature, MIN(severity) AS sev, src_ip, dst_ip, mac, COUNT(*) AS n, "
                "SUM(ts > ?) AS n1h, MAX(id) AS last_id, MAX(ts) AS last_ts FROM alerts WHERE ts > ? "
                "GROUP BY signature_id, src_ip, dst_ip, mac", (now - 3600, now - 86400)).fetchall()
            groups = {}
            for r in rows:
                sid = r["signature_id"]
                if sid is None:
                    continue
                if sid in ENGINE_SIDS:
                    ip, mac = None, None
                else:
                    ip = r["src_ip"] if self.cfg.segment(r["src_ip"]) else \
                        r["dst_ip"] if self.cfg.segment(r["dst_ip"]) else None
                    # 0.11.2: the MAC stored with the alert names the device, even if the IP moved since
                    mac = r["mac"] or (self._owner(c, ip) if ip else None)
                    if not mac:
                        continue
                g = groups.setdefault((sid, mac), {"sid": sid, "signature": r["signature"], "severity": r["sev"],
                                                   "ip": ip, "count_24h": 0, "count_1h": 0, "last_id": 0, "last_ts": 0})
                g["count_24h"] += r["n"]
                g["count_1h"] += r["n1h"] or 0
                g["last_id"], g["last_ts"] = max(g["last_id"], r["last_id"]), max(g["last_ts"], r["last_ts"])
                if r["sev"] is not None and (g["severity"] is None or r["sev"] < g["severity"]):
                    g["severity"] = r["sev"]
            out = []
            for (sid, mac), g in groups.items():
                if g["count_24h"] < self.cfg.noisy_per_day and g["count_1h"] < self.cfg.noisy_per_hour:
                    continue
                dev = c.execute("SELECT mac, ip, hostname, name, segment FROM devices WHERE mac=?",
                                (mac,)).fetchone() if mac else None
                g["mac"] = dev["mac"] if dev else None
                g["hostname"] = dev["hostname"] if dev else None
                g["name"] = dev["name"] if dev else None
                g["segment"] = dev["segment"] if dev else None
                if dev:
                    g["ip"] = dev["ip"] or g["ip"]
                if mac and not dev:
                    continue
                if (sid, g["mac"]) in tuned or (sid, "limit") in tuned:
                    continue
                g["options"] = tune_options(sid, g["signature"], g["severity"])
                out.append(g)
        return sorted(out, key=lambda g: -g["count_24h"])[:30]

    def devices(self, qs):
        """Devices seen in the time range (?hours=), every device ever seen (?all=1),
        devices that joined in the range (?new=1) or devices online now (?active=1).
        Records are kept until the owner chooses Forget, so a device that comes back
        keeps its history."""
        q = ("SELECT mac, ip, hostname, name, hostname_flags, segment, first_seen, last_seen, "
             "lease_expire, bytes_out, bytes_in, flows FROM devices")
        now = time.time()
        with self.conn() as c:
            total = c.execute("SELECT COUNT(*) FROM devices").fetchone()[0]
            if qs.get("all", ["0"])[0] == "1":
                rows = _rows(c.execute(q + " ORDER BY segment, ip"))
            elif qs.get("active", ["0"])[0] == "1":
                rows = _rows(c.execute(q + " WHERE last_seen > ? ORDER BY segment, ip", (now - ACTIVE_S,)))
            elif qs.get("new", ["0"])[0] == "1":
                rows = _rows(c.execute(q + " WHERE first_seen >= ? ORDER BY first_seen DESC", (_since(qs),)))
            else:
                rows = _rows(c.execute(q + " WHERE last_seen >= ? ORDER BY segment, ip", (_since(qs),)))
        for r in rows:
            r["online"] = (r["last_seen"] or 0) > now - ACTIVE_S
        return {"devices": rows, "total": total}

    def flagged(self, qs, c=None):
        """Devices worth a look in the time range, and why: an odd self-chosen name,
        serious IDS alerts (severity 1-2), or traffic the firewall blocked."""
        if c is None:
            with self.conn() as c2:
                return {"devices": self.flagged(qs, c2)}
        since = _since(qs)
        out = {}
        for d in c.execute("SELECT mac, ip, hostname, name, hostname_flags, segment, first_seen, last_seen "
                           "FROM devices WHERE last_seen >= ? OR hostname_flags != ''", (since,)).fetchall():
            reasons = []
            if d["hostname_flags"]:
                reasons.append("odd device name: " + d["hostname_flags"].replace("_", " ").replace(",", ", "))
            n, top = c.execute("SELECT COUNT(*), MIN(severity) FROM alerts WHERE ts >= ? AND severity <= 2 "
                               "AND (mac=? OR (mac IS NULL AND (src_ip=? OR dst_ip=?)))",
                               (since, d["mac"], d["ip"], d["ip"])).fetchone()
            if n:
                reasons.append(f"{n} serious IDS alert{'s' if n != 1 else ''}"
                               + (" (highest: severity 1)" if top == 1 else ""))
            n = c.execute("SELECT COUNT(*) FROM fw_events WHERE ts >= ? AND (mac=? OR (mac IS NULL AND src_ip=?)) "
                          "AND prefix NOT IN ('dz-doh-seen','dz-dot-seen')", (since, d["mac"], d["ip"])).fetchone()[0]
            if n:
                reasons.append(f"{n} blocked by the firewall")
            if reasons:
                row = dict(d)
                row["reasons"] = reasons
                row["online"] = (d["last_seen"] or 0) > time.time() - ACTIVE_S
                out[d["mac"]] = row
        return list(out.values())

    def ollama_models(self, qs):
        """Models installed on a Trusted machine running Ollama (GET /api/tags). Only a
        Trusted device from Dazfire's own list, by MAC; only a port number."""
        mac = (qs.get("mac", [""])[0] or "").lower()
        port = qs.get("port", ["11434"])[0] or "11434"
        if not re.fullmatch(r"([0-9a-f]{2}:){5}[0-9a-f]{2}", mac) or not port.isdigit() or not 0 < int(port) < 65536:
            return 400, {"error": "bad machine or port"}
        with self.conn() as c:
            row = c.execute("SELECT ip, segment FROM devices WHERE mac=?", (mac,)).fetchone()
        if not row or not row["ip"] or row["segment"] != "lan":
            return 409, {"error": "that machine isn't online on the Trusted network"}
        import urllib.request
        try:
            with urllib.request.urlopen(f"http://{row['ip']}:{int(port)}/api/tags", timeout=5) as r:
                data = json.loads(r.read(1024 * 1024))
        except Exception as e:  # noqa: BLE001
            return 502, {"error": f"can't reach Ollama on {row['ip']}:{port} ({type(e).__name__}). On that "
                                  "machine set OLLAMA_HOST=0.0.0.0, restart Ollama, and allow the port "
                                  "from 10.10.10.1 in its firewall."}
        names = sorted(str(m.get("name", ""))[:128] for m in data.get("models", []) if isinstance(m, dict))
        return 200, {"models": [n for n in names if n], "ip": row["ip"]}

    @staticmethod
    def _owner(c, ip, ts=None):
        """The device that had `ip` (at time ts, from the address history; else now)."""
        if ts is not None:
            r = c.execute("SELECT mac FROM ip_history WHERE ip=? AND first_seen <= ? "
                          "ORDER BY first_seen DESC LIMIT 1", (ip, ts + 60)).fetchone()
            if r:
                return r[0]
        r = c.execute("SELECT mac FROM devices WHERE ip=? ORDER BY last_seen DESC LIMIT 1", (ip,)).fetchone()
        return r[0] if r else None

    def device(self, qs):
        mac = (qs.get("mac", [""])[0]).lower()
        if not MAC_RE.match(mac):
            raise ValueError("bad mac")
        day = _since(qs)
        with self.conn() as c:
            dev = c.execute("SELECT * FROM devices WHERE mac=?", (mac,)).fetchone()
            if not dev:
                return None
            ip = dev["ip"]
            return {
                "device": dict(dev),
                "top_destinations": _rows(c.execute(
                    "SELECT dst_ip, dst_port, proto, service, COUNT(*) AS flows, "
                    "SUM(orig_bytes+resp_bytes) AS bytes FROM flows WHERE mac=? AND ts>? "
                    "GROUP BY dst_ip, dst_port, proto ORDER BY bytes DESC LIMIT 20", (mac, day))),
                "dns": _rows(c.execute(
                    "SELECT query, rcode, COUNT(*) AS n FROM dns WHERE src_ip=? AND ts>? "
                    "GROUP BY query, rcode ORDER BY n DESC LIMIT 20", (ip, day))),
                "alerts": _rows(c.execute(
                    "SELECT ts, signature, severity, dst_ip, dst_port FROM alerts "
                    "WHERE (mac=? OR (mac IS NULL AND (src_ip=? OR dst_ip=?))) AND ts>? "
                    "ORDER BY ts DESC LIMIT 20", (mac, ip, ip, day))),
                "addresses": _rows(c.execute(
                    "SELECT ip, first_seen, last_seen FROM ip_history WHERE mac=? "
                    "ORDER BY first_seen DESC LIMIT 10", (mac,))),
                "fw_drops": _rows(c.execute(
                    "SELECT ts, prefix, dst_ip, proto, dst_port FROM fw_events "
                    "WHERE (mac=? OR src_ip=?) AND ts>? ORDER BY ts DESC LIMIT 20", (mac, ip, day))),
            }

    def alerts(self, qs):
        """Each alert with the home device involved: the MAC stored with it, or for older
        alerts the device that held the address at the time (address history)."""
        with self.conn() as c:
            rows = _rows(c.execute(
                "SELECT id, ts, src_ip, src_port, dst_ip, dst_port, proto, signature_id, signature, "
                "category, severity, iface, mac FROM alerts WHERE ts > ? ORDER BY ts DESC LIMIT ?",
                (_since(qs), _limit(qs))))
            devs = {}
            for a in rows:
                if not a["mac"]:
                    ip = a["src_ip"] if self.cfg.segment(a["src_ip"]) else \
                        a["dst_ip"] if self.cfg.segment(a["dst_ip"]) else None
                    a["mac"] = self._owner(c, ip, a["ts"]) if ip else None
                if a["mac"] and a["mac"] not in devs:
                    devs[a["mac"]] = c.execute("SELECT name, hostname FROM devices WHERE mac=?",
                                               (a["mac"],)).fetchone()
                d = devs.get(a["mac"])
                a["name"], a["hostname"] = (d["name"], d["hostname"]) if d else (None, None)
            return rows

    def fw(self, qs):
        kind = qs.get("kind", [""])[0]
        doh = FW_KINDS["doh"] + FW_KINDS["doh_seen"]
        if kind in FW_KINDS:
            where, args = f"AND f.prefix IN ({','.join('?' * len(FW_KINDS[kind]))})", FW_KINDS[kind]
        elif kind == "other":
            where, args = f"AND f.prefix NOT IN ({','.join('?' * len(doh))})", doh
        else:
            where, args = "", ()
        with self.conn() as c:
            return _rows(c.execute(
                "SELECT f.ts, f.prefix, f.in_if, f.out_if, f.mac, f.src_ip, f.dst_ip, f.proto, "
                "f.dst_port, d.hostname, d.name FROM fw_events f LEFT JOIN devices d ON d.mac=f.mac "
                f"WHERE f.ts > ? {where} ORDER BY f.ts DESC LIMIT ?", (_since(qs), *args, _limit(qs))))

    def dns_top(self, qs):
        with self.conn() as c:
            return _rows(c.execute(
                "SELECT query, COUNT(*) AS n, SUM(rcode='NXDOMAIN') AS nx, "
                "COUNT(DISTINCT src_ip) AS clients FROM dns WHERE ts > ? "
                "GROUP BY query ORDER BY n DESC LIMIT ?", (_since(qs), _limit(qs, 25, 200))))

    def destinations(self, qs):
        with self.conn() as c:
            rows = _rows(c.execute(
                "SELECT dst_ip, dst_port, proto, service, COUNT(*) AS flows, "
                "SUM(orig_bytes+resp_bytes) AS bytes, COUNT(DISTINCT mac) AS devices "
                "FROM flows WHERE ts > ? GROUP BY dst_ip, dst_port, proto "
                "ORDER BY bytes DESC LIMIT ?", (_since(qs), _limit(qs, 50, 200))))
        return [r for r in rows if not self.cfg.segment(r["dst_ip"])][:25]


class UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, path, timeout):
        super().__init__("localhost", timeout=timeout)
        self.unix_path = path

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self.unix_path)


def unix_call(sock_path, method, path, payload=None, timeout=60, name="service"):
    """Forward a JSON request to a local service over its Unix socket."""
    conn = UnixHTTPConnection(sock_path, timeout=timeout)
    try:
        body = json.dumps(payload).encode() if payload is not None else None
        conn.request(method, path, body=body, headers={"Content-Type": "application/json"} if body else {})
        r = conn.getresponse()
        return r.status, json.loads(r.read(2 * 1024 * 1024) or b"{}")
    except (OSError, ValueError, http.client.HTTPException) as e:
        log.warning("%s unreachable: %s", name, e)
        return 503, {"error": f"{name} unavailable (is it running?)"}
    finally:
        conn.close()


def ai_call(cfg, method, path, payload=None):
    return unix_call(cfg.ai_socket, method, path, payload, cfg.ai_timeout * 3 + 15, "AI service")


def enf_call(cfg, method, path, payload=None):
    return unix_call(cfg.enf_socket, method, path, payload, 90, "Rule enforcer")


AI_POST = {"/api/ai/explain-alert": "/explain_alert", "/api/ai/explain-device": "/explain_device",
           "/api/ai/ask": "/ask"}
ENF_POST = {"/api/rules/approve": "/approve", "/api/rules/reject": "/reject", "/api/rules/remove": "/remove",
            "/api/devices/name": "/name", "/api/devices/forget": "/forget",
            # 0.13 AI settings: the enforcer checks the PIN and keeps the keys
            "/api/ai/settings": "/ai/set", "/api/ai/forget-key": "/ai/forget-key", "/api/ai/redteam": "/ai/redteam"}
KEY_PATHS = {"/api/ai/settings"}   # carry an API key: HTTPS only, always
MANUAL_TYPES = ("quarantine_device", "block_device_internet", "untrust_device")
# Rule types that would cut the approving device off from this dashboard
LOCKOUT_TYPES = ("quarantine_device", "untrust_device")


def locks_out_requester(cfg, api, rid, client_ip):
    """True if approving rule `rid` would lock the browser that sent the approval
    out of the dashboard (it is that same device). The homeowner is told to approve
    from another device instead; a locked-out owner would need the console."""
    code, ov = enf_call(cfg, "GET", "/rules")
    if code != 200:
        return False
    rule = next((r for r in ov.get("pending", []) if r.get("id") == rid), None)
    if not rule or rule.get("type") not in LOCKOUT_TYPES:
        return False
    dev = (rule.get("params") or {}).get("device") or {}
    if dev.get("ip") == client_ip:
        return True
    with api.conn() as c:
        row = c.execute("SELECT mac FROM devices WHERE ip=? ORDER BY last_seen DESC LIMIT 1",
                        (client_ip,)).fetchone()
    return bool(row and row[0] == dev.get("mac"))


def rules_request(cfg, text):
    """Homeowner's words -> AI drafts -> enforcer validates each draft.
    The AI's drafts never reach the firewall directly; the enforcer decides."""
    code, ai = ai_call(cfg, "POST", "/propose", {"question": text})
    if code != 200:
        return code, ai
    result = ai.get("result") or {}
    proposals = []
    for intent in result.get("proposals", []):
        ecode, out = enf_call(cfg, "POST", "/propose", {"intent": intent, "source": "ai", "request_text": text})
        proposals.append({"intent": intent, "accepted": ecode == 200,
                          "rule": out if ecode == 200 else None,
                          "reason": None if ecode == 200 else out.get("error")})
    return 200, {"ai": {k: ai.get(k) for k in ("result", "flags", "warnings", "meta")}, "proposals": proposals}


class Handler(BaseHTTPRequestHandler):
    server_version = "dazfire"
    sys_version = ""
    api: Api = None
    auth: Auth = None
    ROUTES = {
        "/api/summary": "summary", "/api/devices": "devices", "/api/device": "device",
        "/api/alerts": "alerts", "/api/fw": "fw", "/api/dns/top": "dns_top",
        "/api/destinations": "destinations", "/api/devices/flagged": "flagged",
    }

    def _send(self, code, body, ctype, extra=None):
        self.send_response(code)
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        for k, v in SECURITY_HEADERS.items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _json(self, code, obj, extra=None):
        self._send(code, json.dumps(obj, default=str).encode(), "application/json", extra)

    def _tls(self):
        return isinstance(self.connection, ssl.SSLSocket)

    def _cookie(self, token, age):
        return (COOKIE_TLS if self._tls() else COOKIE).format(token, age)

    def _plain_redirect(self):
        """HTTPS is on and this arrived as plain HTTP: send it to https:// (same host
        and port), except the home CA certificate and its instructions."""
        if not getattr(self.server, "tls", False) or self._tls():
            return False
        u = urlparse(self.path)
        if u.path == "/ca.crt" and self.command in ("GET", "HEAD"):
            try:
                body = Path(self.api.cfg.web_tls_ca).read_bytes()
            except OSError:
                self._json(404, {"error": "no CA certificate"})
                return True
            self._send(200, body, "application/x-x509-ca-cert",
                       {"Content-Disposition": 'attachment; filename="dazfire-home-ca.crt"'})
            return True
        if u.path == "/trust" and self.command in ("GET", "HEAD"):
            self._trust_page()
            return True
        host = (self.headers.get("Host") or self.api.cfg.web_bind).strip()
        self._send(301, b"", "text/plain", {"Location": f"https://{host}{u.path if u.path.startswith('/') else '/'}"})
        return True

    def _trust_page(self):
        """How to install the home CA, with its fingerprint to compare against the one
        dazfire-tls-setup printed on the console (this page itself may be plain HTTP)."""
        try:
            der = ssl.PEM_cert_to_DER_cert(Path(self.api.cfg.web_tls_ca).read_text())
            import hashlib
            h = hashlib.sha256(der).hexdigest().upper()
            fp = ":".join(h[i:i + 2] for i in range(0, len(h), 2))
        except (OSError, ValueError):
            fp = "(no certificate yet: run sudo dazfire-tls-setup)"
        page = (STATIC / "trust.html").read_text().replace("{{FINGERPRINT}}", fp)
        self._send(200, page.encode(), "text/html; charset=utf-8")

    def _token(self):
        return cookie_token(self.headers.get("Cookie"))

    def _logged_in(self):
        return self.auth.check(self._token())

    def _host_ok(self):
        host = (self.headers.get("Host") or "").strip().lower()
        name = host[1:].split("]")[0] if host.startswith("[") else host.rsplit(":", 1)[0] if ":" in host else host
        if name in self.api.cfg.allowed_hosts:
            return True
        self._json(421, {"error": "unexpected Host header"})
        return False

    def do_GET(self):
        if not self._host_ok() or self._plain_redirect():
            return
        u = urlparse(self.path)
        if u.path in PLAIN_OK:          # also available over HTTPS
            if u.path == "/trust":
                return self._trust_page()
            try:
                return self._send(200, Path(self.api.cfg.web_tls_ca).read_bytes(), "application/x-x509-ca-cert",
                                  {"Content-Disposition": 'attachment; filename="dazfire-home-ca.crt"'})
            except OSError:
                return self._json(404, {"error": "no CA certificate"})
        if u.path in PUBLIC:
            name, ctype = FILES[u.path]
            return self._send(200, (STATIC / name).read_bytes(), ctype)
        if not self._logged_in():
            if u.path.startswith("/api/"):
                return self._json(401, {"error": "login required"})
            return self._send(302, b"", "text/plain", {"Location": "/login"})
        if u.path == "/api/ai/usage":
            code, obj = ai_call(self.api.cfg, "GET", "/usage")
            return self._json(code, obj)
        if u.path == "/api/rules":
            code, obj = enf_call(self.api.cfg, "GET", "/rules")
            return self._json(code, obj)
        if u.path == "/api/ai/settings":
            code, obj = enf_call(self.api.cfg, "GET", "/ai")
            if code == 200:
                obj["https"] = self._tls()
            return self._json(code, obj)
        if u.path == "/api/ai/ollama-models":
            return self._json(*self.api.ollama_models(parse_qs(u.query)))
        if u.path == "/api/alerts/noisy":
            tuned = set()
            code, ov = enf_call(self.api.cfg, "GET", "/rules")
            if code == 200:
                for r in ov.get("pending", []) + ov.get("active", []):
                    if r.get("type") == "tune_alert":
                        p = r.get("params") or {}
                        tuned.add((p.get("sid"), (p.get("device") or {}).get("mac")))
                        if p.get("action") == "limit":
                            tuned.add((p.get("sid"), "limit"))
            try:
                return self._json(200, {"alerts": self.api.noisy({}, tuned),
                                        "per_day": self.api.cfg.noisy_per_day,
                                        "per_hour": self.api.cfg.noisy_per_hour})
            except Exception:
                log.exception("noisy alerts failed")
                return self._json(500, {"error": "internal error"})
        if u.path in FILES:
            name, ctype = FILES[u.path]
            return self._send(200, (STATIC / name).read_bytes(), ctype)
        method = self.ROUTES.get(u.path)
        if not method:
            return self._json(404, {"error": "not found"})
        try:
            result = getattr(self.api, method)(parse_qs(u.query))
        except ValueError as e:
            return self._json(400, {"error": str(e)})
        except Exception:
            log.exception("api error")
            return self._json(500, {"error": "internal error"})
        if result is None:
            return self._json(404, {"error": "not found"})
        self._json(200, result)

    do_HEAD = do_GET

    def do_POST(self):
        if not self._host_ok():
            return
        if getattr(self.server, "tls", False) and not self._tls():
            return self._json(403, {"error": "use https://"})   # never take a password over plain HTTP
        path = urlparse(self.path).path
        if path not in AI_POST and path not in ENF_POST and path not in ("/api/rules/request", "/api/rules/manual",
                                                                          "/api/rules/tune", "/api/login",
                                                                          "/api/logout"):
            return self._json(405, {"error": "read-only"})
        if path not in ("/api/login",) and not self._logged_in():
            return self._json(401, {"error": "login required"})
        # CSRF defence: a cross-site form/image can't add custom headers or a JSON
        # content type without a CORS preflight, which this server never approves.
        if self.headers.get("X-Dazfire-Request") != "1" or \
                not (self.headers.get("Content-Type") or "").startswith("application/json"):
            return self._json(403, {"error": "missing request header"})
        try:
            n = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            n = 0
        if n <= 0 or n > 4096:
            return self._json(400, {"error": "bad request size"})
        try:
            payload = json.loads(self.rfile.read(n))
            assert isinstance(payload, dict)
        except (ValueError, AssertionError):
            return self._json(400, {"error": "invalid JSON"})
        cfg = self.api.cfg
        if path == "/api/login":
            try:
                token = self.auth.login(self.client_address[0], payload.get("password"))
            except LoginRefused as e:
                extra = {"Retry-After": str(e.retry_after)} if e.retry_after else None
                log.warning("dashboard login refused from %s: %s", self.client_address[0], e)
                return self._json(e.code, {"error": str(e)}, extra)
            log.info("dashboard login from %s", self.client_address[0])
            return self._json(200, {"ok": True}, {"Set-Cookie": self._cookie(token, 7 * 86400)})
        if path == "/api/logout":
            self.auth.logout(self._token())
            return self._json(200, {"ok": True}, {"Set-Cookie": self._cookie("", 0)})
        if path in KEY_PATHS and not self._tls():
            return self._json(403, {"error": "API keys are only accepted over HTTPS. Set it up with "
                                             "sudo dazfire-tls-setup, then use https://dazfire.home:8080"})
        if path in AI_POST:
            code, obj = ai_call(cfg, "POST", AI_POST[path], payload)
        elif path in ENF_POST:
            if path == "/api/rules/approve" and locks_out_requester(cfg, self.api, payload.get("id"),
                                                                   self.client_address[0]):
                return self._json(409, {"error": "This rule targets the device you're using right now, so "
                                                 "approving it would lock you out of this dashboard. Approve "
                                                 "it from another Trusted device."})
            code, obj = enf_call(cfg, "POST", ENF_POST[path], payload)
        elif path == "/api/rules/request":
            text = payload.get("text")
            if not isinstance(text, str) or not text.strip() or len(text) > 500:
                return self._json(400, {"error": "describe what to block (max 500 characters)"})
            code, obj = rules_request(cfg, text.strip())
        elif path == "/api/rules/tune":  # dashboard Tune... buttons; the enforcer re-validates everything
            sid, mac, action = payload.get("sid"), payload.get("mac"), payload.get("action")
            code, obj = enf_call(cfg, "POST", "/propose", {
                "intent": {"type": "tune_alert", "sid": sid, "mac": mac, "action": action}, "source": "manual",
                "request_text": "dashboard Tune button"})
        else:  # /api/rules/manual: dashboard buttons, no AI involved
            if payload.get("type") not in MANUAL_TYPES:
                return self._json(400, {"error": "unsupported"})
            code, obj = enf_call(cfg, "POST", "/propose", {
                "intent": {"type": payload["type"], "mac": payload.get("mac")}, "source": "manual",
                "request_text": "dashboard button"})
        self._json(code, obj)

    def do_PUT(self):
        self._json(405, {"error": "not allowed"})

    do_DELETE = do_PATCH = do_PUT

    def log_message(self, fmt, *args):
        log.info("%s %s", self.address_string(), fmt % args)


class DualServer(ThreadingHTTPServer):
    """HTTPS and plain HTTP on one port (0.12.2), so no firewall rule changes.
    Each connection's first byte is peeked in its own thread: 0x16 starts a TLS
    handshake, anything else is plain HTTP, which the handler only redirects.
    A slow or silent client ties up its own thread, never the accept loop."""
    daemon_threads = True
    tls = False
    ctx = None

    def finish_request(self, request, client_address):
        if self.tls:
            try:
                request.settimeout(15)
                first = request.recv(1, socket.MSG_PEEK)
                if first == b"\x16":
                    request = self.ctx.wrap_socket(request, server_side=True)
                if not first:
                    return
            except (OSError, ssl.SSLError) as e:
                log.debug("TLS handshake from %s failed: %s", client_address[0], e)
                return
            request.settimeout(None)
        self.RequestHandlerClass(request, client_address, self)

    def shutdown_request(self, request):
        try:
            super().shutdown_request(request)
        except OSError:
            pass


def tls_context(cfg):
    if cfg.web_tls in ("no", "off", "false", "0"):
        return None
    if not (os.path.exists(cfg.web_tls_cert) and os.path.exists(cfg.web_tls_key)):
        if cfg.web_tls in ("yes", "on", "true", "1"):
            raise SystemExit("tls = yes but no certificate: run 'sudo dazfire-tls-setup'")
        return None
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(cfg.web_tls_cert, cfg.web_tls_key)
    return ctx


def main():
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    cfg = Config()
    Handler.api = Api(cfg)
    Handler.auth = Auth(cfg.web_password_file)
    if not Handler.auth.configured():
        log.warning("no dashboard password set: run 'sudo dazfire-set-dashboard-password'")
    srv = DualServer((cfg.web_bind, cfg.web_port), Handler)
    srv.ctx = tls_context(cfg)
    srv.tls = srv.ctx is not None
    log.info("dashboard on %s://%s:%s/", "https" if srv.tls else "http", cfg.web_bind, cfg.web_port)
    srv.serve_forever()


if __name__ == "__main__":
    main()
