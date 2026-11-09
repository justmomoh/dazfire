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
"""
import http.client
import json
import logging
import re
import socket
import time
from contextlib import closing
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from . import db
from .config import Config

log = logging.getLogger("dazfire.web")
STATIC = Path(__file__).parent / "static"
FILES = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/app.js": ("app.js", "text/javascript; charset=utf-8"),
    "/style.css": ("style.css", "text/css; charset=utf-8"),
}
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


def _limit(qs, default=100, maximum=500):
    try:
        return max(1, min(int(qs.get("limit", [default])[0]), maximum))
    except ValueError:
        return default


def _rows(cur):
    return [dict(r) for r in cur.fetchall()]


class Api:
    def __init__(self, cfg):
        self.cfg = cfg

    def conn(self):
        return closing(db.connect_ro(self.cfg.db))

    def summary(self, qs):
        day = time.time() - 86400
        with self.conn() as c:
            one = lambda sql, *a: c.execute(sql, a).fetchone()[0]
            return {
                "generated": time.time(),
                "devices": one("SELECT COUNT(*) FROM devices"),
                "devices_active": one("SELECT COUNT(*) FROM devices WHERE last_seen > ?", time.time() - 900),
                "devices_new_24h": one("SELECT COUNT(*) FROM devices WHERE first_seen > ?", day),
                "devices_flagged": one("SELECT COUNT(*) FROM devices WHERE hostname_flags != ''"),
                "alerts_24h": one("SELECT COUNT(*) FROM alerts WHERE ts > ?", day),
                "fw_drops_24h": one("SELECT COUNT(*) FROM fw_events WHERE ts > ?", day),
                "flows_24h": one("SELECT COUNT(*) FROM flows WHERE ts > ?", day),
                "dns_24h": one("SELECT COUNT(*) FROM dns WHERE ts > ?", day),
                "dns_nx_24h": one("SELECT COUNT(*) FROM dns WHERE ts > ? AND rcode='NXDOMAIN'", day),
            }

    def devices(self, qs):
        with self.conn() as c:
            return _rows(c.execute(
                "SELECT mac, ip, hostname, hostname_flags, segment, first_seen, last_seen, "
                "lease_expire, bytes_out, bytes_in, flows FROM devices ORDER BY segment, ip"))

    def device(self, qs):
        mac = (qs.get("mac", [""])[0]).lower()
        if not MAC_RE.match(mac):
            raise ValueError("bad mac")
        day = time.time() - 86400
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
                    "WHERE src_ip=? OR dst_ip=? ORDER BY ts DESC LIMIT 20", (ip, ip))),
                "fw_drops": _rows(c.execute(
                    "SELECT ts, prefix, dst_ip, proto, dst_port FROM fw_events "
                    "WHERE mac=? OR src_ip=? ORDER BY ts DESC LIMIT 20", (mac, ip))),
            }

    def alerts(self, qs):
        with self.conn() as c:
            return _rows(c.execute(
                "SELECT id, ts, src_ip, src_port, dst_ip, dst_port, proto, signature_id, signature, "
                "category, severity, iface FROM alerts ORDER BY ts DESC LIMIT ?", (_limit(qs),)))

    def fw(self, qs):
        with self.conn() as c:
            return _rows(c.execute(
                "SELECT f.ts, f.prefix, f.in_if, f.out_if, f.mac, f.src_ip, f.dst_ip, f.proto, "
                "f.dst_port, d.hostname FROM fw_events f LEFT JOIN devices d ON d.mac=f.mac "
                "ORDER BY f.ts DESC LIMIT ?", (_limit(qs),)))

    def dns_top(self, qs):
        with self.conn() as c:
            return _rows(c.execute(
                "SELECT query, COUNT(*) AS n, SUM(rcode='NXDOMAIN') AS nx, "
                "COUNT(DISTINCT src_ip) AS clients FROM dns WHERE ts > ? "
                "GROUP BY query ORDER BY n DESC LIMIT ?", (time.time() - 86400, _limit(qs, 25, 200))))

    def destinations(self, qs):
        with self.conn() as c:
            rows = _rows(c.execute(
                "SELECT dst_ip, dst_port, proto, service, COUNT(*) AS flows, "
                "SUM(orig_bytes+resp_bytes) AS bytes, COUNT(DISTINCT mac) AS devices "
                "FROM flows WHERE ts > ? GROUP BY dst_ip, dst_port, proto "
                "ORDER BY bytes DESC LIMIT ?", (time.time() - 86400, _limit(qs, 50, 200))))
        return [r for r in rows if not self.cfg.segment(r["dst_ip"])][:25]


class UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, path, timeout):
        super().__init__("localhost", timeout=timeout)
        self.unix_path = path

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self.unix_path)


def ai_call(cfg, method, path, payload=None):
    """Forward to dazfire-ai. Returns (status, json)."""
    conn = UnixHTTPConnection(cfg.ai_socket, timeout=cfg.ai_timeout * 3 + 15)
    try:
        body = json.dumps(payload).encode() if payload is not None else None
        conn.request(method, path, body=body, headers={"Content-Type": "application/json"} if body else {})
        r = conn.getresponse()
        return r.status, json.loads(r.read(1024 * 1024) or b"{}")
    except (OSError, ValueError, http.client.HTTPException) as e:
        log.warning("dazfire-ai unreachable: %s", e)
        return 503, {"error": "AI service unavailable (is dazfire-ai running?)"}
    finally:
        conn.close()


AI_POST = {"/api/ai/explain-alert": "/explain_alert", "/api/ai/explain-device": "/explain_device",
           "/api/ai/ask": "/ask"}


class Handler(BaseHTTPRequestHandler):
    server_version = "dazfire"
    sys_version = ""
    api: Api = None
    ROUTES = {
        "/api/summary": "summary", "/api/devices": "devices", "/api/device": "device",
        "/api/alerts": "alerts", "/api/fw": "fw", "/api/dns/top": "dns_top",
        "/api/destinations": "destinations",
    }

    def _send(self, code, body, ctype):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        for k, v in SECURITY_HEADERS.items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _json(self, code, obj):
        self._send(code, json.dumps(obj, default=str).encode(), "application/json")

    def _host_ok(self):
        host = (self.headers.get("Host") or "").strip().lower()
        name = host[1:].split("]")[0] if host.startswith("[") else host.rsplit(":", 1)[0] if ":" in host else host
        if name in self.api.cfg.allowed_hosts:
            return True
        self._json(421, {"error": "unexpected Host header"})
        return False

    def do_GET(self):
        if not self._host_ok():
            return
        u = urlparse(self.path)
        if u.path == "/api/ai/usage":
            code, obj = ai_call(self.api.cfg, "GET", "/usage")
            return self._json(code, obj)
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
        target = AI_POST.get(urlparse(self.path).path)
        if not target:
            return self._json(405, {"error": "read-only"})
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
        code, obj = ai_call(self.api.cfg, "POST", target, payload)
        self._json(code, obj)

    def do_PUT(self):
        self._json(405, {"error": "not allowed"})

    do_DELETE = do_PATCH = do_PUT

    def log_message(self, fmt, *args):
        log.info("%s %s", self.address_string(), fmt % args)


def main():
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    cfg = Config()
    Handler.api = Api(cfg)
    srv = ThreadingHTTPServer((cfg.web_bind, cfg.web_port), Handler)
    log.info("dashboard on http://%s:%s/", cfg.web_bind, cfg.web_port)
    srv.serve_forever()


if __name__ == "__main__":
    main()
