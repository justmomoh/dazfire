"""
dazfire-enforcer: root, CAP_NET_ADMIN only, no IP networking (Unix socket +
netlink). Its socket belongs to group 'dazfire-ctl', which contains the
dashboard user but NOT the AI user: the AI process cannot even connect here.
"""
import json
import logging
import os
import signal
import socketserver
import threading
from http.server import BaseHTTPRequestHandler

from ..config import Config
from .core import Enforcer, Refused

log = logging.getLogger("dazfire.enforcer")
MAX_BODY = 8192


class Handler(BaseHTTPRequestHandler):
    enf: Enforcer = None
    server_version = "dazfire-enforcer"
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
        if self.path == "/rules":
            return self._json(200, self.enf.overview())
        if self.path == "/ai":
            return self._json(200, self.enf.ai.status())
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
            if self.path == "/propose":
                out = self.enf.propose(req.get("intent"), req.get("source"), str(req.get("request_text") or ""))
            elif self.path == "/approve":
                out = self.enf.approve(req.get("id"), req.get("pin"))
            elif self.path == "/reject":
                out = self.enf.reject(req.get("id"))
            elif self.path == "/name":
                out = self.enf.rename(req.get("mac"), req.get("name"), req.get("pin"))
            elif self.path == "/forget":
                out = self.enf.forget(req.get("mac"), req.get("pin"))
            elif self.path == "/ai/set":
                out = self.enf.ai.set(req)
            elif self.path == "/ai/forget-key":
                out = self.enf.ai.forget_key(req)
            elif self.path == "/ai/redteam":
                out = self.enf.ai.start_redteam()
            elif self.path == "/remove":
                out = self.enf.remove(req.get("id"), req.get("pin"))
            else:
                return self._json(404, {"error": "not found"})
        except Refused as e:
            return self._json(e.code, {"error": str(e)})
        except Exception:
            log.exception("enforcer request failed")
            return self._json(500, {"error": "internal error"})
        self._json(200, out)

    def log_message(self, fmt, *args):
        log.info(fmt % args)


class Server(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True


def main():
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    cfg = Config()
    enf = Enforcer(cfg)
    Handler.enf = enf
    stop = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    enf.reconcile()  # re-apply approved rules immediately at start
    threading.Thread(target=enf.loop, args=(stop,), daemon=True).start()
    path = cfg.enf_socket
    if os.path.exists(path):
        os.unlink(path)
    old = os.umask(0o117)  # 0660: root + group dazfire-ctl (the dashboard), nobody else
    srv = Server(path, Handler)
    os.umask(old)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    log.info("dazfire-enforcer on %s (pin_set=%s)", path, enf.pin.is_set())
    stop.wait()
    srv.shutdown()


if __name__ == "__main__":
    main()
