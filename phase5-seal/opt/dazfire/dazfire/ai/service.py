"""
dazfire-ai: the only process that holds the API key.

Listens on a Unix socket (/run/dazfire-ai/ai.sock, group 'dazfire'), so only
the local dashboard process can reach it. The LAN-facing web process never
sees the key; if it were compromised, the attacker could at most make
rate-limited, budget-capped requests, never read the key.
"""
import json
import logging
import os
import re
import socketserver
from http.server import BaseHTTPRequestHandler

from ..config import Config
from .engine import Engine, Refused

log = logging.getLogger("dazfire.ai")
MAC_RE = re.compile(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$")
MAX_BODY = 4096
MAX_QUESTION = 500


class Handler(BaseHTTPRequestHandler):
    engine: Engine = None
    server_version = "dazfire-ai"
    sys_version = ""

    def address_string(self):
        return "unix"

    def _json(self, code, obj):
        body = json.dumps(obj, default=str).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/usage":
            return self._json(200, self.engine.usage())
        self._json(404, {"error": "not found"})

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        if n <= 0 or n > MAX_BODY:
            return self._json(400, {"error": "bad request size"})
        try:
            req = json.loads(self.rfile.read(n))
            assert isinstance(req, dict)
        except (ValueError, AssertionError):
            return self._json(400, {"error": "invalid JSON"})
        try:
            if self.path == "/explain_alert":
                aid = req.get("id")
                if not isinstance(aid, int) or aid <= 0:
                    raise Refused("bad alert id", 400)
                out = self.engine.run("explain_alert", aid)
            elif self.path == "/explain_device":
                mac = str(req.get("mac", "")).lower()
                if not MAC_RE.match(mac):
                    raise Refused("bad mac", 400)
                out = self.engine.run("explain_device", mac)
            elif self.path == "/propose":
                q = req.get("question")
                if not isinstance(q, str) or not q.strip():
                    raise Refused("empty request", 400)
                if len(q) > MAX_QUESTION:
                    raise Refused(f"request too long (max {MAX_QUESTION} characters)", 400)
                out = self.engine.run("propose", None, q.strip())
            elif self.path == "/ask":
                q = req.get("question")
                if not isinstance(q, str) or not q.strip():
                    raise Refused("empty question", 400)
                if len(q) > MAX_QUESTION:
                    raise Refused(f"question too long (max {MAX_QUESTION} characters)", 400)
                out = self.engine.run("ask", None, q.strip())
            else:
                return self._json(404, {"error": "not found"})
        except Refused as e:
            return self._json(e.code, {"error": str(e)})
        except Exception:
            log.exception("ai request failed")
            return self._json(500, {"error": "internal error"})
        self._json(200, out)

    def log_message(self, fmt, *args):
        log.info(fmt % args)


class Server(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True


def main():
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    cfg = Config()
    Handler.engine = Engine(cfg)
    path = cfg.ai_socket
    if os.path.exists(path):
        os.unlink(path)
    old = os.umask(0o117)  # socket 0660: owner + group 'dazfire' (the web process)
    srv = Server(path, Handler)
    os.umask(old)
    log.info("dazfire-ai on %s (provider=%s model=%s)", path, Handler.engine.provider.name,
             getattr(Handler.engine.provider, "model", ""))
    srv.serve_forever()


if __name__ == "__main__":
    main()
