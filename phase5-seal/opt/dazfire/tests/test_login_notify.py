"""0.9: dashboard login and phone notifications."""
import http.client
import json
import os
import tempfile
import threading
import time
import unittest
from http.server import ThreadingHTTPServer

from dazfire import db
from dazfire.auth import Auth, LoginRefused, cookie_token
from dazfire.config import Config
from dazfire.enforce.pin import make_hash
from dazfire.notify import Notifier, in_quiet, safe_name


def _cfg(d, extra=""):
    with open(f"{d}/c.conf", "w") as f:
        f.write(f"[paths]\ndb = {d}/x.db\n[web]\npassword_file = {d}/pass\nbind = 127.0.0.1\nport = 0\n"
                f"[notify]\nenabled = yes\nstate_dir = {d}\nquiet_hours =\n{extra}")
    cfg = Config(f"{d}/c.conf")
    db.connect_rw(cfg.db).close()
    return cfg


class Clock:
    def __init__(self, t=1_800_000_000.0):
        self.t = t

    def __call__(self):
        return self.t


class TestAuth(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.path = f"{self.d}/pass"
        self.clock = Clock()

    def test_no_password_means_no_login(self):
        a = Auth(self.path, self.clock)
        self.assertFalse(a.configured())
        with self.assertRaises(LoginRefused) as cm:
            a.login("10.10.10.5", "anything")
        self.assertEqual(cm.exception.code, 503)

    def test_login_session_expiry_logout(self):
        with open(self.path, "w") as f:
            f.write(make_hash("correct horse", 1000))
        a = Auth(self.path, self.clock)
        with self.assertRaises(LoginRefused):
            a.login("10.10.10.5", "wrong")
        tok = a.login("10.10.10.5", "correct horse")
        self.assertTrue(a.check(tok))
        self.assertFalse(a.check(tok + "x"))
        self.assertFalse(a.check(None))
        self.clock.t += 11 * 3600
        self.assertTrue(a.check(tok))            # used within 12 h: still in
        self.clock.t += 13 * 3600
        self.assertFalse(a.check(tok))           # idle more than 12 h: out
        tok = a.login("10.10.10.5", "correct horse")
        a.logout(tok)
        self.assertFalse(a.check(tok))

    def test_absolute_limit(self):
        with open(self.path, "w") as f:
            f.write(make_hash("correct horse", 1000))
        a = Auth(self.path, self.clock)
        tok = a.login("10.10.10.5", "correct horse")
        for _ in range(16):                      # active every 11 h for 7+ days
            self.clock.t += 11 * 3600
            a.check(tok)
        self.assertFalse(a.check(tok))

    def test_lockout_per_device_and_network(self):
        with open(self.path, "w") as f:
            f.write(make_hash("correct horse", 1000))
        a = Auth(self.path, self.clock)
        for _ in range(5):
            with self.assertRaises(LoginRefused):
                a.login("10.10.10.66", "guess")
        with self.assertRaises(LoginRefused) as cm:   # locked even with the right password
            a.login("10.10.10.66", "correct horse")
        self.assertEqual(cm.exception.code, 429)
        self.assertTrue(a.login("10.10.10.5", "correct horse"))   # another device is fine
        self.clock.t += 601
        self.assertTrue(a.login("10.10.10.66", "correct horse"))
        for i in range(30):                                        # spread over many addresses
            with self.assertRaises(LoginRefused):
                a.login(f"10.10.10.{100 + i}", "guess")
        with self.assertRaises(LoginRefused) as cm:
            a.login("10.10.10.5", "correct horse")
        self.assertEqual(cm.exception.code, 429)

    def test_password_change_logs_everyone_out(self):
        with open(self.path, "w") as f:
            f.write(make_hash("correct horse", 1000))
        a = Auth(self.path, self.clock)
        tok = a.login("10.10.10.5", "correct horse")
        time.sleep(0.01)
        with open(self.path, "w") as f:
            f.write(make_hash("battery staple", 1000))
        os.utime(self.path, (time.time() + 5, time.time() + 5))
        self.assertFalse(a.check(tok))
        with self.assertRaises(LoginRefused):
            a.login("10.10.10.5", "correct horse")

    def test_cookie_parsing(self):
        self.assertEqual(cookie_token("a=1; dz_session=abc; b=2"), "abc")
        self.assertIsNone(cookie_token("dz_session="))
        self.assertIsNone(cookie_token(None))


class TestDashboardLoginOverHTTP(unittest.TestCase):
    """The real dashboard server: everything but the login page needs a session."""

    @classmethod
    def setUpClass(cls):
        from dazfire import web
        cls.d = tempfile.mkdtemp()
        cfg = _cfg(cls.d)
        with open(cfg.web_password_file, "w") as f:
            f.write(make_hash("correct horse", 1000))
        web.Handler.api = web.Api(cfg)
        web.Handler.auth = Auth(cfg.web_password_file)
        cls.srv = ThreadingHTTPServer(("127.0.0.1", 0), web.Handler)
        cls.port = cls.srv.server_address[1]
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()

    def req(self, method, path, body=None, cookie=None, hdr=True):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        h = {"Host": "localhost"}
        if body is not None:
            h["Content-Type"] = "application/json"
            if hdr:
                h["X-Dazfire-Request"] = "1"
        if cookie:
            h["Cookie"] = "dz_session=" + cookie
        c.request(method, path, json.dumps(body) if body is not None else None, h)
        r = c.getresponse()
        data = r.read()
        return r.status, dict(r.getheaders()), data

    def test_flow(self):
        st, h, _ = self.req("GET", "/")
        self.assertEqual((st, h.get("Location")), (302, "/login"))
        self.assertEqual(self.req("GET", "/api/summary")[0], 401)
        self.assertEqual(self.req("POST", "/api/rules/request", {"text": "block x"})[0], 401)
        self.assertEqual(self.req("GET", "/login")[0], 200)
        self.assertEqual(self.req("GET", "/manifest.webmanifest")[0], 200)
        self.assertEqual(self.req("GET", "/icon-192.png")[0], 200)
        self.assertEqual(self.req("POST", "/api/login", {"password": "correct horse"}, hdr=False)[0], 403)  # CSRF
        self.assertEqual(self.req("POST", "/api/login", {"password": "nope"})[0], 401)
        st, h, _ = self.req("POST", "/api/login", {"password": "correct horse"})
        self.assertEqual(st, 200)
        sc = h["Set-Cookie"]
        self.assertIn("HttpOnly", sc)
        self.assertIn("SameSite=Strict", sc)
        tok = cookie_token(sc.split(";")[0])
        self.assertEqual(self.req("GET", "/", cookie=tok)[0], 200)
        st, _, data = self.req("GET", "/api/summary", cookie=tok)
        self.assertEqual(st, 200)
        self.assertIn("version", json.loads(data))
        self.assertEqual(self.req("POST", "/api/logout", {}, cookie=tok)[0], 200)
        self.assertEqual(self.req("GET", "/api/summary", cookie=tok)[0], 401)


class TestNotify(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.clock = Clock(time.time())
        self.sent = []
        self.svc = {"suricata": "active", "dazfire-web": "active"}
        self.pend = []

    def make(self, extra="", send=None):
        cfg = _cfg(self.d, extra)
        self.boot = ["boot-1", self.clock.t - 3600]
        return cfg, Notifier(cfg, send=send or self.sent.append, clock=self.clock,
                             services=lambda: dict(self.svc), pending=lambda: list(self.pend),
                             boot=lambda: tuple(self.boot))

    def add_device(self, cfg, mac, ip, host, seg):
        c = db.connect_rw(cfg.db)
        c.execute("INSERT INTO devices(mac, ip, hostname, segment, first_seen, last_seen) VALUES(?,?,?,?,?,?)",
                  (mac, ip, host, seg, self.clock.t, self.clock.t))
        c.commit()
        c.close()

    def test_first_run_no_flood_then_grouped(self):
        cfg, n = self.make()
        self.add_device(cfg, "02:00:00:00:03:01", "10.10.10.150", "old", "lan")
        self.clock.t += 1
        n.cycle()
        self.assertEqual(self.sent, [])                 # history before setup: not sent
        self.clock.t += 60
        for i, (host, seg, ip) in enumerate((("blink-device", "iot", "10.10.30.150"),
                                             ("<script>alert(1)</script>", "lan", "10.10.10.151"))):
            self.add_device(cfg, f"02:00:00:00:03:1{i}", ip, host, seg)
        n.cycle()
        self.assertEqual(len(self.sent), 1)
        m = self.sent[0]
        self.assertEqual(m["title"], "2 new devices")
        self.assertIn('"blink-device" (device-supplied name) at 10.10.30.150 (Untrusted)', m["message"])
        self.assertNotIn("<", m["message"])
        n.cycle()
        self.assertEqual(len(self.sent), 1)             # nothing new: nothing sent

    def test_alerts_name_the_device(self):
        """0.14: the phone says which device, by the owner's name, and a tap opens it."""
        cfg, n = self.make()
        n.cycle()
        tv, cam = "02:00:00:00:03:40", "02:00:00:00:03:41"
        self.add_device(cfg, tv, "10.10.30.150", "android-8f2a", "iot")
        self.add_device(cfg, cam, "10.10.30.151", "cam\nApproved!", "iot")
        c = db.connect_rw(cfg.db)
        c.execute("UPDATE devices SET name='Living room TV' WHERE mac=?", (tv,))
        # the TV had .150 when the alert fired; a phone has it now
        c.execute("INSERT INTO ip_history(mac, ip, first_seen, last_seen) VALUES(?,?,?,?)",
                  (tv, "10.10.30.150", self.clock.t - 600, self.clock.t))
        c.execute("UPDATE devices SET ip='10.10.30.199' WHERE mac=?", (tv,))
        c.execute("INSERT INTO devices(mac, ip, segment, first_seen, last_seen) VALUES(?,?,?,?,?)",
                  ("02:00:00:00:03:42", "10.10.30.150", "iot", self.clock.t, self.clock.t))
        c.execute("INSERT INTO alerts(ts, src_ip, dst_ip, signature, severity) VALUES(?,?,?,?,?)",
                  (self.clock.t - 60, "10.10.30.150", "203.0.113.9", "ET MALWARE CnC", 1))
        c.commit()
        c.close()
        self.sent.clear()
        n.state["device_ts"] = self.clock.t + 1          # only the alert in this round
        n.cycle()
        m = self.sent[0]
        self.assertEqual(m["title"], "Security alert: Living room TV")
        self.assertEqual(m["message"], "Living room TV (Untrusted, 10.10.30.150): ET MALWARE CnC")
        self.assertEqual(m["click"], f"https://dazfire.home:8080/#/device/{tv}")
        # the MAC recorded with the alert wins; a device-supplied name stays labelled and cleaned
        c = db.connect_rw(cfg.db)
        c.execute("INSERT INTO alerts(ts, src_ip, dst_ip, signature, severity, mac) VALUES(?,?,?,?,?,?)",
                  (self.clock.t, "10.10.30.150", "203.0.113.9", "ET MALWARE CnC", 1, cam))
        c.execute("INSERT INTO alerts(ts, src_ip, dst_ip, signature, severity, mac) VALUES(?,?,?,?,?,?)",
                  (self.clock.t, "10.10.30.199", "203.0.113.9", "ET MALWARE CnC", 1, tv))
        c.commit()
        c.close()
        self.clock.t += 60
        n.cycle()
        m = self.sent[-1]
        self.assertEqual(m["title"], "2 security alerts")
        self.assertIn('"camApproved" (device-supplied name) (Untrusted, 10.10.30.150): ET MALWARE CnC', m["message"])
        self.assertIn("Living room TV (Untrusted, 10.10.30.199)", m["message"])
        self.assertEqual(m["click"], "https://dazfire.home:8080/#/alerts")
        self.assertNotIn("\n" + "Approved", m["message"])

    def test_dns_bypass_names_the_device(self):
        cfg, n = self.make()
        n.cycle()
        self.add_device(cfg, "02:00:00:00:03:50", "10.10.30.160", "roku", "iot")
        c = db.connect_rw(cfg.db)
        c.execute("UPDATE devices SET name='Kids TV box'")
        for _ in range(3):
            c.execute("INSERT INTO fw_events(ts, prefix, src_ip) VALUES(?,?,?)", (self.clock.t + 1, "dz-doh", "10.10.30.160"))
        c.commit()
        c.close()
        self.sent.clear()
        n.state["device_ts"] = self.clock.t + 1
        self.clock.t += 60
        n.cycle()
        m = self.sent[0]
        self.assertEqual((m["title"], m["message"]),
                         ("DNS bypass blocked: Kids TV box",
                          "Kids TV box (Untrusted, 10.10.30.160) tried to skip Dazfire's DNS 3x (blocked)"))

    def test_minimal_detail(self):
        cfg, n = self.make("detail = minimal\n")
        n.cycle()
        self.clock.t += 60
        self.add_device(cfg, "02:00:00:00:03:20", "10.10.30.160", "blink-device", "iot")
        n.cycle()
        self.assertEqual(self.sent[0]["message"], "New device on the Untrusted network")
        self.assertNotIn("click", self.sent[0])          # minimal: no device link either

    def test_ids_and_approval(self):
        cfg, n = self.make()
        n.cycle()
        c = db.connect_rw(cfg.db)
        c.execute("INSERT INTO alerts(ts, src_ip, dst_ip, signature_id, signature, severity) "
                  "VALUES(?,?,?,?,?,?)", (self.clock.t, "10.10.30.105", "203.0.113.9", 2027758, "ET MALWARE CnC", 1))
        c.execute("INSERT INTO alerts(ts, src_ip, dst_ip, signature_id, signature, severity) "
                  "VALUES(?,?,?,?,?,?)", (self.clock.t, "10.10.10.102", "57.144.51.54", 2016149, "ET INFO STUN", 3))
        c.commit()
        c.close()
        self.pend = [{"id": 7, "description": "Quarantine \"cam\" (device-supplied name) at 10.10.30.105"}]
        n.cycle()
        titles = [m["title"] for m in self.sent]
        self.assertEqual(titles, ["Security alert", "Rule waiting for approval"])
        self.assertIn("Unnamed device (Untrusted, 10.10.30.105): ET MALWARE CnC", self.sent[0]["message"])
        self.assertNotIn("STUN", " ".join(m["message"] for m in self.sent))   # severity 3: not notified
        n.cycle()
        self.assertEqual(len(self.sent), 2)            # the same pending rule isn't repeated

    def test_quiet_hours_hold_except_urgent(self):
        lt = time.localtime(self.clock.t)
        now_min = lt.tm_hour * 60 + lt.tm_min
        a, b = (now_min - 30) % 1440, (now_min + 30) % 1440
        spec = f"{a // 60:02d}:{a % 60:02d}-{b // 60:02d}:{b % 60:02d}"
        self.assertTrue(in_quiet(spec, self.clock.t))
        cfg, n = self.make()
        cfg.notify_quiet_hours = spec
        n.cycle()
        self.clock.t += 1
        self.add_device(cfg, "02:00:00:00:03:30", "10.10.10.170", "phone", "lan")
        self.svc["suricata"] = "failed"
        n.cycle()
        n.cycle()                                         # second check: suricata really down
        self.assertEqual([m["title"] for m in self.sent], ["Dazfire health"])
        self.assertIn("suricata is failed", self.sent[0]["message"])
        self.clock.t += 3600                              # quiet hours over
        n.cycle()
        self.assertEqual(self.sent[-1]["title"], "New device")

    def test_health_two_strikes_and_recovery(self):
        cfg, n = self.make()
        n.cycle()
        self.svc["dazfire-web"] = "activating"
        n.cycle()
        self.assertEqual(self.sent, [])                   # one blip: no alarm
        self.svc["dazfire-web"] = "active"
        n.cycle()
        self.svc["suricata"] = "failed"
        n.cycle(); n.cycle(); n.cycle()
        self.assertEqual(len(self.sent), 1)               # told once, not every minute
        self.svc["suricata"] = "active"
        n.cycle()
        self.assertEqual(self.sent[-1]["message"], "suricata is running again")

    def test_offline_retry_and_rate_limit(self):
        fails = {"n": 2}

        def flaky(m):
            if fails["n"]:
                fails["n"] -= 1
                raise OSError("network unreachable")
            self.sent.append(m)
        cfg, n = self.make("max_per_hour = 2\n", send=flaky)
        n.cycle()
        self.clock.t += 1
        self.add_device(cfg, "02:00:00:00:03:40", "10.10.10.180", "phone", "lan")
        n.cycle()
        n.cycle()
        self.assertEqual(self.sent, [])                   # internet down twice: queued
        n.cycle()
        self.assertEqual([m["title"] for m in self.sent], ["New device"])
        for i in range(3):                                # hourly limit (2): the 3rd waits
            self.clock.t += 60
            self.add_device(cfg, f"02:00:00:00:03:5{i}", f"10.10.10.19{i}", f"p{i}", "lan")
            n.cycle()
        self.assertEqual(len(self.sent), 2)
        self.clock.t += 3600
        n.cycle()
        self.assertEqual(self.sent[-1]["title"], "2 new devices")   # held ones, grouped

    def test_ntfy_request(self):
        """The real sender, against a local stand-in for the ntfy server."""
        from http.server import BaseHTTPRequestHandler
        got = {}

        class H(BaseHTTPRequestHandler):
            def do_POST(self):
                got["body"] = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                got["auth"] = self.headers.get("Authorization")
                got["ctype"] = self.headers.get("Content-Type")
                self.send_response(200)
                self.end_headers()

            def log_message(self, *a):
                pass
        srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        cfg = _cfg(self.d)
        cfg.notify_server = f"http://127.0.0.1:{srv.server_address[1]}"   # tests only; config demands https
        with open(f"{self.d}/topic", "w") as f:
            f.write("dazfire-abcdefghijkl\n")
        with open(f"{self.d}/token", "w") as f:
            f.write("tk_secret\n")
        cfg.notify_topic_file, cfg.notify_token_file = f"{self.d}/topic", f"{self.d}/token"
        n = Notifier(cfg)
        n._send({"title": "New device", "message": "x", "priority": 3, "tags": ["shield"]})
        srv.shutdown()
        self.assertEqual(got["body"]["topic"], "dazfire-abcdefghijkl")
        self.assertEqual(got["body"]["click"], "https://dazfire.home:8080/")
        self.assertEqual(got["auth"], "Bearer tk_secret")
        self.assertEqual(got["ctype"], "application/json")
        with open(f"{self.d}/topic", "w") as f:
            f.write("bad topic; rm -rf\n")
        with self.assertRaises(RuntimeError):
            n._send({"title": "t", "message": "m", "priority": 3})

    def test_restart_notice(self):
        """0.10.1: after a reboot (power cut, update), one message saying Dazfire is back."""
        cfg, n = self.make()
        n.cycle()
        n.cycle()
        self.assertEqual(self.sent, [])                    # first run, same boot: nothing
        last = self.clock.t
        self.clock.t += 20 * 60                            # 20 minutes without power...
        self.boot = ["boot-2", last + 17 * 60]             # ...machine back 3 minutes ago
        n2 = Notifier(cfg, send=self.sent.append, clock=self.clock, services=lambda: dict(self.svc),
                      pending=lambda: [], boot=lambda: tuple(self.boot))
        n2.cycle()
        self.assertEqual(len(self.sent), 1)
        self.assertEqual(self.sent[0]["title"], "Dazfire health")
        self.assertIn("restarted at", self.sent[0]["message"])
        self.assertIn("down for about 17 min", self.sent[0]["message"])
        n2.cycle()
        self.assertEqual(len(self.sent), 1)                # told once
        n3 = Notifier(cfg, send=self.sent.append, clock=self.clock, services=lambda: dict(self.svc),
                      pending=lambda: [], boot=lambda: tuple(self.boot))
        n3.cycle()
        self.assertEqual(len(self.sent), 1)                # service restart, same boot: silent

    def test_safe_name(self):
        self.assertEqual(safe_name("cam\nNew rule approved!"), '"camNewruleapproved" (device-supplied name)')
        self.assertEqual(safe_name(""), "unnamed device")

    def test_config_guards(self):
        d = tempfile.mkdtemp()
        with open(f"{d}/c.conf", "w") as f:
            f.write("[notify]\nserver = http://ntfy.sh\n")
        with self.assertRaises(ValueError):
            Config(f"{d}/c.conf")


if __name__ == "__main__":
    unittest.main()
