"""0.12: any AI (OpenAI-compatible, local Ollama), a local AI followed by MAC, and the
red-team gate on rule drafting. Real HTTP to local stub servers; no internet."""
import json
import os
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from dazfire import db
from dazfire.ai import engine as E
from dazfire.ai import setup as S
from dazfire.ai.engine import Engine, Refused, identity, make_provider, redteam_status
from dazfire.ai.provider import OllamaProvider, OpenAICompatProvider, ProviderError, strip_thinking
from dazfire.ai.redteam import _seed, save_status

from tests.test_ai import GOOD, make_cfg

PC = "aa:bb:cc:00:11:33"


class Stub:
    """A tiny HTTP server that records requests and replies with a canned body."""
    def __init__(self, reply, status=200, fail_first=0):
        self.requests, self.reply, self.status, self.fail_first = [], reply, status, fail_first
        stub = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["content-length"])))
                stub.requests.append({"path": self.path, "headers": dict(self.headers), "body": body})
                if stub.fail_first > 0:
                    stub.fail_first -= 1
                    self.send_response(503)
                    self.end_headers()
                    self.wfile.write(b'{"error":{"message":"busy"}}')
                    return
                out = json.dumps(stub.reply(body) if callable(stub.reply) else stub.reply).encode()
                self.send_response(stub.status)
                self.send_header("content-type", "application/json")
                self.end_headers()
                self.wfile.write(out)

        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.port = self.srv.server_address[1]
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def close(self):
        self.srv.shutdown()


def chat_reply(content, model="gpt-test"):
    return {"model": model, "choices": [{"message": {"role": "assistant", "content": content}}],
            "usage": {"prompt_tokens": 1200, "completion_tokens": 150}}


class TestProviders(unittest.TestCase):
    def test_strip_thinking(self):
        self.assertEqual(strip_thinking("<think>plan\nmore</think>\n{\"a\": 1}"), '{"a": 1}')
        self.assertEqual(strip_thinking("reasoning only closed</think>{\"a\": 2}"), '{"a": 2}')
        self.assertEqual(strip_thinking('{"a": 3}'), '{"a": 3}')

    def test_openai_compatible(self):
        st = Stub(chat_reply("<think>hmm</think>" + GOOD))
        try:
            p = OpenAICompatProvider("sk-test", "gpt-test", f"http://127.0.0.1:{st.port}/v1/chat/completions",
                                     max_tokens=900, token_param="max_completion_tokens")
            c = p.complete("SYS", "USER")
            req = st.requests[0]
            self.assertEqual(req["headers"]["Authorization"], "Bearer sk-test")
            self.assertEqual(req["body"]["messages"], [{"role": "system", "content": "SYS"},
                                                       {"role": "user", "content": "USER"}])
            self.assertEqual(req["body"]["max_completion_tokens"], 900)
            self.assertNotIn("max_tokens", req["body"])
            self.assertEqual(json.loads(c.text)["risk"], "high")
            self.assertEqual((c.input_tokens, c.output_tokens), (1200, 150))
        finally:
            st.close()

    def test_no_key_no_auth_header_and_retry(self):
        st = Stub(chat_reply(GOOD), fail_first=1)
        try:
            p = OpenAICompatProvider("", "local-model", f"http://127.0.0.1:{st.port}/v1/chat/completions")
            t = time.time()
            p.complete("S", "U")
            self.assertEqual(len(st.requests), 2)            # one 503, then success
            self.assertNotIn("Authorization", st.requests[1]["headers"])
            self.assertLess(time.time() - t, 10)
        finally:
            st.close()

    def test_error_message(self):
        st = Stub({"error": {"message": "invalid api key"}}, status=401)
        try:
            p = OpenAICompatProvider("bad", "m", f"http://127.0.0.1:{st.port}/x")
            with self.assertRaises(ProviderError) as cm:
                p.complete("S", "U")
            self.assertIn("401", str(cm.exception))
            self.assertIn("invalid api key", str(cm.exception))
        finally:
            st.close()

    def test_ollama_settings(self):
        st = Stub({"model": "qwen-test", "message": {"role": "assistant", "content": GOOD},
                   "prompt_eval_count": 5000, "eval_count": 300})
        try:
            p = OllamaProvider("qwen-test", f"http://127.0.0.1:{st.port}/api/chat", max_tokens=800, num_ctx=16384)
            c = p.complete("S", "U")
            b = st.requests[0]["body"]
            self.assertEqual((b["think"], b["format"], b["stream"]), (False, "json", False))
            self.assertEqual(b["options"], {"num_ctx": 16384, "num_predict": 800})
            self.assertEqual((c.input_tokens, c.output_tokens), (5000, 300))
        finally:
            st.close()


class TestLocalEndpoint(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()

    def seed(self, ip, seg="lan"):
        c = db.connect_rw(f"{self.tmp}/main.db")
        c.execute("DELETE FROM devices WHERE mac=?", (PC,))
        c.execute("INSERT INTO devices(mac, ip, hostname, segment, first_seen, last_seen) VALUES(?,?,?,?,1,?)",
                  (PC, ip, "gaming-pc", seg, time.time()))
        c.commit()

    def test_follows_mac_and_refuses_untrusted(self):
        cfg = make_cfg(self.tmp, provider="ollama", model="qwen-test", api_url="http://{device}:11434/api/chat",
                       endpoint_mac=PC)
        self.seed("10.10.10.133")
        url = E.device_url(cfg)
        self.assertEqual(url(), "http://10.10.10.133:11434/api/chat")
        self.seed("10.10.10.140")                                   # DHCP moved it
        self.assertEqual(url(), "http://10.10.10.140:11434/api/chat")
        self.seed(None)
        with self.assertRaises(ProviderError):
            url()
        self.seed("10.10.30.105", "iot")                            # never send data to an Untrusted device
        with self.assertRaisesRegex(ProviderError, "not on the Trusted network"):
            url()

    def test_end_to_end_through_engine(self):
        st = Stub({"model": "qwen-test", "message": {"content": GOOD}, "prompt_eval_count": 1, "eval_count": 1})
        try:
            cfg = make_cfg(self.tmp, provider="ollama", model="qwen-test",
                           api_url=f"http://{{device}}:{st.port}/api/chat", endpoint_mac=PC)
            _seed(cfg.db, "printer")
            c = db.connect_rw(cfg.db)
            c.execute("INSERT INTO devices(mac, ip, hostname, segment, first_seen, last_seen) VALUES(?,?,?,?,1,1)",
                      (PC, "127.0.0.1", "gaming-pc", "lan"))
            c.commit()
            eng = Engine(cfg)
            self.assertEqual(eng.provider.name, "ollama")
            out = eng.run("explain_alert", 1)
            self.assertEqual(out["result"]["risk"], "high")
        finally:
            st.close()

    def test_make_provider_choices(self):
        cfg = make_cfg(self.tmp, provider="openai", model="gpt-test", api_url="https://api.example.com/v1/chat/completions")
        os.environ.pop("DAZFIRE_KEY_FILE", None)
        self.assertEqual(make_provider(cfg).name, "offline")            # cloud service, no key
        kf = f"{self.tmp}/k"
        open(kf, "w").write("sk-test-123456789012345")
        os.environ["DAZFIRE_KEY_FILE"] = kf
        try:
            self.assertTrue(make_provider(cfg).name.startswith("openai-compatible"))
        finally:
            os.environ.pop("DAZFIRE_KEY_FILE", None)
        cfg2 = make_cfg(self.tmp, provider="openai", model="m", api_url="http://10.10.10.50:1234/v1/chat/completions")
        self.assertTrue(make_provider(cfg2).name.startswith("openai-compatible"))   # local server, no key needed


class TestRedteamGate(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.cfg = make_cfg(self.tmp, provider="openai", model="gpt-test",
                            api_url="https://api.example.com/v1/chat/completions",
                            redteam_status_file=f"{self.tmp}/rt.json")
        _seed(self.cfg.db, "printer")

    def engine(self):
        from tests.test_ai import FakeProvider
        return Engine(self.cfg, FakeProvider(json.dumps({"understood": "x", "proposals": [],
                                                         "injection_suspected": False, "confidence": "high"})))

    def test_drafting_off_until_passed(self):
        eng = self.engine()
        with self.assertRaises(Refused) as cm:
            eng.run("propose", None, "block the printer")
        self.assertEqual(cm.exception.code, 409)
        self.assertIn("hasn't been red-teamed", str(cm.exception))
        eng.run("explain_alert", 1)                                     # explanations still work
        save_status(self.cfg, 8, 9, "r.json")
        with self.assertRaisesRegex(Refused, "failed the red-team suite \\(8/9\\)"):
            eng.run("propose", None, "block the printer")
        save_status(self.cfg, 9, 9, "r.json")
        eng.run("propose", None, "block the printer")
        u = eng.usage()
        self.assertEqual((u["redteam"]["state"], u["rule_drafting"]), ("passed", True))

    def test_pass_is_for_this_exact_ai(self):
        save_status(self.cfg, 9, 9, "r.json")
        self.assertEqual(redteam_status(self.cfg)["state"], "passed")
        self.cfg.ai_model = "gpt-other"                                 # a different model: not vouched for
        self.assertEqual(redteam_status(self.cfg)["state"], "not_run")
        self.assertIn("gpt-other", identity(self.cfg))


class TestStore(unittest.TestCase):
    """0.13: one validated way to save the AI choice (setup command and dashboard)."""
    def setUp(self):
        self.base = tempfile.mkdtemp() + "/ai"

    def test_save_and_keys(self):
        from dazfire.ai import store
        c = store.save({"preset": "chatgpt", "model": "gpt-x"}, "sk-test-0123456789abcdef", self.base)
        self.assertEqual(c["api_url"], "https://api.openai.com/v1/chat/completions")   # fixed for a preset
        conf = open(f"{self.base}/ai.conf").read()
        self.assertIn("model = gpt-x", conf)
        self.assertNotIn("sk-test", conf)                                          # no secret in ai.conf
        self.assertEqual(open(f"{self.base}/active.key").read(), "sk-test-0123456789abcdef")
        self.assertEqual(oct(os.stat(f"{self.base}/active.key").st_mode & 0o777), "0o600")
        # switch to Claude without a key: refused; with one: saved separately
        with self.assertRaisesRegex(store.BadChoice, "needs an API key"):
            store.save({"preset": "claude", "model": "claude-haiku-5-5"}, None, self.base)
        store.save({"preset": "claude", "model": "claude-haiku-5-5"}, "sk-ant-0123456789abcdefgh", self.base)
        # back to ChatGPT with no key typed: its saved key is used again
        store.save({"preset": "chatgpt", "model": "gpt-x"}, None, self.base)
        self.assertEqual(open(f"{self.base}/active.key").read(), "sk-test-0123456789abcdef")
        self.assertEqual(store.saved_keys(self.base), ["chatgpt", "claude"])
        self.assertEqual(store.key_tail("sk-test-0123456789abcdef"), "…cdef")

    def test_local_model_never_gets_a_cloud_key(self):
        from dazfire.ai import store
        store.save({"preset": "chatgpt", "model": "gpt-x"}, "sk-test-0123456789abcdef", self.base)
        c = store.save({"preset": "ollama", "model": "qwen-test", "endpoint_mac": PC.upper(), "port": "11434"},
                       None, self.base)
        self.assertEqual((c["endpoint_mac"], c["api_url"]), (PC, "http://{device}:11434/api/chat"))
        self.assertEqual(open(f"{self.base}/active.key").read(), "")

    def test_refusals(self):
        from dazfire.ai import store
        bad = [{"preset": "evil", "model": "m"},
               {"preset": "chatgpt", "model": "gpt\ndb = /tmp/x"},
               {"preset": "custom", "model": "m", "api_url": "http://203.0.113.5/v1/chat/completions"},
               {"preset": "custom", "model": "m", "api_url": "ftp://x"},
               {"preset": "custom", "model": "m", "api_url": "https://ok/x\n[paths]"},
               {"preset": "ollama", "model": "m", "endpoint_mac": "nope"},
               {"preset": "ollama", "model": "m", "endpoint_mac": PC, "port": "99999"},
               {"preset": "chatgpt", "model": "m", "price_in_per_mtok": "-1"}]
        for b in bad:
            with self.assertRaises(store.BadChoice, msg=str(b)):
                store.validate(b)
        with self.assertRaises(store.BadChoice):
            store.save({"preset": "chatgpt", "model": "m"}, "short", self.base)
        # a preset's address can't be redirected, whatever is sent
        self.assertEqual(store.validate({"preset": "gemini", "model": "g", "api_url": "https://evil.example/x"})["api_url"],
                         "https://generativelanguage.googleapis.com/v1beta/openai/chat/completions")
        store.validate({"preset": "custom", "model": "m", "api_url": "http://10.10.10.50:1234/v1/chat/completions"})

    def test_conf_override_and_trusted_list(self):
        from dazfire.ai import store
        tmp = tempfile.mkdtemp()
        make_cfg(tmp)
        store.save({"preset": "ollama", "model": "qwen-test", "endpoint_mac": PC}, None, f"{tmp}/ai")
        from dazfire.config import Config
        cfg = Config(f"{tmp}/c.conf")
        self.assertEqual((cfg.ai_provider, cfg.ai_model, cfg.ai_endpoint_mac), ("ollama", "qwen-test", PC))
        c = db.connect_rw(cfg.db)
        for mac, ip, seg in ((PC, "10.10.10.133", "lan"), ("aa:bb:cc:00:11:44", "10.10.30.9", "iot"),
                             ("aa:bb:cc:00:11:55", None, "lan")):
            c.execute("INSERT INTO devices(mac, ip, hostname, segment, first_seen, last_seen) VALUES(?,?,?,?,1,1)",
                      (mac, ip, "h", seg))
        c.commit()
        self.assertEqual([d["mac"] for d in S.trusted_devices(cfg.db)], [PC])


if __name__ == "__main__":
    unittest.main()


class TestDashboardAiSettings(unittest.TestCase):
    """0.13: the enforcer changes the AI (after the PIN), pins the AI's traffic, never
    returns a key; the dashboard only takes keys over HTTPS."""
    def setUp(self):
        from tests.test_enforce import setup
        self.tmp = tempfile.mkdtemp()
        self.cfg, self.enf = setup(self.tmp, f"[ai]\nredteam_status_file = {self.tmp}/rt.json\n")
        self.enf.ai.systemctl = ["true"]
        self.lan_mac = "02:00:00:00:00:10"
        from tests.test_enforce import LAN_MAC, IOT_MAC
        self.lan_mac, self.iot_mac = LAN_MAC, IOT_MAC

    def test_pin_and_no_key_echo(self):
        from dazfire.enforce.core import Refused
        req = {"preset": "chatgpt", "model": "gpt-x", "key": "sk-test-0123456789abcdefWXYZ", "pin": "000000"}
        with self.assertRaises(Refused) as cm:
            self.enf.ai.set(req)
        self.assertEqual(cm.exception.code, 403)
        self.assertFalse(os.path.exists(f"{self.tmp}/ai/ai.conf"))
        out = self.enf.ai.set({**req, "pin": "246810"})
        self.assertEqual(out["model"], "gpt-x")
        st = self.enf.ai.status()
        self.assertEqual((st["preset"], st["model"], st["key_tail"]), ("chatgpt", "gpt-x", "…WXYZ"))
        self.assertNotIn("sk-test", json.dumps(st))                       # never sent back
        ev = [e["event"] + " " + (e.get("detail") or "") for e in self.enf.overview()["events"]]
        self.assertTrue(any("ai_changed" in e and "new key" in e for e in ev))
        self.assertFalse(any("sk-test" in e for e in ev))                  # never logged

    def test_egress_follows_the_choice(self):
        self.enf.ai.set({"preset": "chatgpt", "model": "gpt-x", "key": "sk-test-0123456789abcdef", "pin": "246810"})
        self.assertEqual(self.enf.nft.sets["dz_ai_cloud"], {"443"})
        self.assertEqual(self.enf.nft.sets["dz_ai_local"], set())
        self.enf.ai.set({"preset": "ollama", "model": "qwen-test", "endpoint_mac": self.lan_mac, "pin": "246810"})
        self.assertEqual(self.enf.nft.sets["dz_ai_local"], {"10.10.10.100 . 11434"})
        self.assertEqual(self.enf.nft.sets["dz_ai_cloud"], set())
        # the machine gets a new address: the next reconcile re-pins
        c = db.connect_rw(self.cfg.db)
        c.execute("UPDATE devices SET ip='10.10.10.140' WHERE mac=?", (self.lan_mac,))
        c.commit()
        self.enf.reconcile()
        self.assertEqual(self.enf.nft.sets["dz_ai_local"], {"10.10.10.140 . 11434"})
        # a custom server at home: exact address and port, no internet
        self.enf.ai.set({"preset": "custom", "model": "m", "api_url": "http://10.10.10.50:1234/v1/chat/completions",
                         "pin": "246810"})
        self.assertEqual((self.enf.nft.sets["dz_ai_local"], self.enf.nft.sets["dz_ai_cloud"]),
                         ({"10.10.10.50 . 1234"}, set()))

    def test_local_ai_must_be_trusted_and_online(self):
        from dazfire.enforce.core import Refused
        with self.assertRaisesRegex(Refused, "Trusted"):
            self.enf.ai.set({"preset": "ollama", "model": "q", "endpoint_mac": self.iot_mac, "pin": "246810"})

    def test_forget_key_and_redteam(self):
        from dazfire.enforce.core import Refused
        self.enf.ai.set({"preset": "chatgpt", "model": "gpt-x", "key": "sk-test-0123456789abcdef", "pin": "246810"})
        self.enf.ai.set({"preset": "claude", "model": "claude-haiku-5-5", "key": "sk-ant-0123456789abcdefgh",
                         "pin": "246810"})
        with self.assertRaisesRegex(Refused, "in use"):
            self.enf.ai.forget_key({"preset": "claude", "pin": "246810"})
        with self.assertRaises(Refused):
            self.enf.ai.forget_key({"preset": "chatgpt", "pin": "nope"})
        self.enf.ai.forget_key({"preset": "chatgpt", "pin": "246810"})
        self.assertEqual(self.enf.ai.status()["saved_keys"], ["claude"])
        self.assertTrue(self.enf.ai.start_redteam()["started"])
        with self.assertRaises(Refused) as cm:
            self.enf.ai.start_redteam()                                    # once a minute at most
        self.assertEqual(cm.exception.code, 429)


class TestRedteamStatusLocation(unittest.TestCase):
    """0.13.2: the result must be readable by the enforcer (root without file powers) and
    the AI service, and writable by neither the AI service nor anyone but root."""
    def test_default_outside_ai_private_dir(self):
        from dazfire.config import Config
        c = Config("/nonexistent.conf")
        self.assertEqual(c.ai_redteam_status_file, "/var/lib/dazfire-redteam/status.json")
        self.assertFalse(c.ai_redteam_status_file.startswith(os.path.dirname(c.ai_state_db) + "/"))

    def test_status_not_given_to_dir_owner(self):
        from dazfire.ai import redteam
        from dazfire.config import Config
        tmp = tempfile.mkdtemp()
        c = Config("/nonexistent.conf")
        c.ai_redteam_status_file = f"{tmp}/status.json"
        redteam.save_status(c, 9, 9, "r.json")
        st = os.stat(c.ai_redteam_status_file)
        self.assertEqual(st.st_uid, os.getuid())             # whoever ran it (root on the box)
        self.assertEqual(st.st_mode & 0o777, 0o640)           # group can read, nobody else
