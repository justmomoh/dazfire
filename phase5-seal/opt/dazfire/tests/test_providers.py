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


class TestSetup(unittest.TestCase):
    def test_render_conf(self):
        t = S.render_conf({"preset": "chatgpt", "provider": "openai", "model": "gpt-x",
                           "api_url": "https://api.openai.com/v1/chat/completions",
                           "token_param": "max_completion_tokens", "endpoint_mac": ""})
        self.assertIn("[ai]", t)
        self.assertIn("model = gpt-x", t)
        self.assertNotIn("key", t.split("\n", 1)[1].replace("keys are", ""))   # never a secret in ai.conf

    def test_render_conf_refuses(self):
        base = {"preset": "custom", "provider": "openai", "model": "m", "endpoint_mac": ""}
        for url in ("http://203.0.113.5/v1/chat/completions", "ftp://x", "https://ok\n[paths]"):
            with self.assertRaises(ValueError, msg=url):
                S.render_conf({**base, "api_url": url})
        with self.assertRaises(ValueError):
            S.render_conf({**base, "api_url": "https://x/v1", "model": "m\ndb = /tmp/evil"})
        S.render_conf({**base, "api_url": "http://10.10.10.50:1234/v1/chat/completions"})   # LAN http is fine

    def test_conf_override_and_trusted_list(self):
        tmp = tempfile.mkdtemp()
        cfg = make_cfg(tmp)
        with open(f"{tmp}/ai.conf", "w") as f:
            f.write(S.render_conf({"preset": "ollama", "provider": "ollama", "model": "qwen-test",
                                   "api_url": "http://{device}:11434/api/chat", "endpoint_mac": PC}))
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
