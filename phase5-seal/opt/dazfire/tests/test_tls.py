"""0.12.2: HTTPS for the dashboard. Real TLS on a local port, certificates made by
openssl the way dazfire-tls-setup makes them (skipped where openssl is missing)."""
import http.client
import json
import os
import shutil
import socket
import ssl
import subprocess
import tempfile
import threading
import time
import unittest

from dazfire import web
from dazfire.auth import Auth
from dazfire.enforce.pin import make_hash

from tests.test_ai import make_cfg

HAVE_OPENSSL = shutil.which("openssl") is not None


def sh(*a, cwd):
    subprocess.run(a, cwd=cwd, check=True, capture_output=True)


def make_certs(d):
    """A name-constrained CA and a server cert, as dazfire-tls-setup makes them; plus a
    rogue cert for another website signed by the same CA."""
    open(f"{d}/ca.cnf", "w").write(
        "[req]\ndistinguished_name=dn\nprompt=no\nx509_extensions=v3\n[dn]\nCN=Dazfire Home CA (test)\n[v3]\n"
        "basicConstraints=critical,CA:true,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign\n"
        "subjectKeyIdentifier=hash\nnameConstraints=critical,permitted;DNS:dazfire.home,permitted;DNS:.dazfire.home,"
        "permitted;IP:10.10.10.0/255.255.255.0,permitted;IP:10.10.99.0/255.255.255.0\n")
    sh("openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", "ca.key", cwd=d)
    sh("openssl", "req", "-new", "-x509", "-days", "30", "-key", "ca.key", "-config", "ca.cnf", "-out", "ca.crt", cwd=d)
    for name, san in (("server", "DNS:dazfire.home,IP:10.10.10.1"), ("rogue", "DNS:www.example.com")):
        open(f"{d}/{name}.cnf", "w").write(f"[e]\nbasicConstraints=critical,CA:false\nextendedKeyUsage=serverAuth\n"
                                           f"subjectAltName={san}\n")
        sh("openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", f"{name}.key", cwd=d)
        sh("openssl", "req", "-new", "-key", f"{name}.key", "-subj", f"/CN={name}", "-out", f"{name}.csr", cwd=d)
        sh("openssl", "x509", "-req", "-days", "30", "-in", f"{name}.csr", "-CA", "ca.crt", "-CAkey", "ca.key",
           "-set_serial", "7", "-extfile", f"{name}.cnf", "-extensions", "e", "-out", f"{name}.crt", cwd=d)


@unittest.skipUnless(HAVE_OPENSSL, "openssl not installed")
class TestHttps(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        make_certs(cls.tmp)
        open(f"{cls.tmp}/pw", "w").write(make_hash("correct horse battery", iterations=1000))
        conf = os.path.join(cls.tmp, "c.conf")
        with open(conf, "w") as f:
            f.write(f"[paths]\ndb = {cls.tmp}/main.db\n[ai]\nstate_db = {cls.tmp}/ai.db\nsocket = {cls.tmp}/ai.sock\n"
                    f"[web]\nbind = 127.0.0.1\nport = 0\npassword_file = {cls.tmp}/pw\ntls = yes\n"
                    f"tls_cert = {cls.tmp}/server.crt\ntls_key = {cls.tmp}/server.key\ntls_ca = {cls.tmp}/ca.crt\n"
                    f"allowed_hosts = dazfire.home,10.10.10.1,127.0.0.1\n")
        from dazfire.config import Config
        cfg = Config(conf)
        from dazfire import db
        db.connect_rw(cfg.db).close()
        web.Handler.api = web.Api(cfg)
        web.Handler.auth = Auth(cfg.web_password_file)
        cls.srv = web.DualServer(("127.0.0.1", 0), web.Handler)
        cls.srv.ctx = web.tls_context(cfg)
        cls.srv.tls = True
        cls.port = cls.srv.server_address[1]
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        # the client trusts only the home CA, and checks the name dazfire.home
        cls.cctx = ssl.create_default_context(cafile=f"{cls.tmp}/ca.crt")

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()

    def https(self, method, path, body=None, headers=None):
        c = http.client.HTTPSConnection("127.0.0.1", self.port, context=self.cctx, timeout=10)
        c.sock = self.cctx.wrap_socket(socket.create_connection(("127.0.0.1", self.port), timeout=10),
                                       server_hostname="dazfire.home")
        c.request(method, path, body=body, headers={"Host": "dazfire.home", **(headers or {})})
        r = c.getresponse()
        return r.status, dict(r.getheaders()), r.read()

    def plain(self, method, path, body=None, headers=None):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        c.request(method, path, body=body, headers={"Host": "10.10.10.1:8080", **(headers or {})})
        r = c.getresponse()
        return r.status, dict(r.getheaders()), r.read()

    def test_https_serves_and_verifies(self):
        st, _, body = self.https("GET", "/login")
        self.assertEqual(st, 200)
        self.assertIn(b"<", body)

    def test_plain_http_redirects(self):
        st, h, _ = self.plain("GET", "/devices?x=1")
        self.assertEqual(st, 301)
        self.assertEqual(h["Location"], "https://10.10.10.1:8080/devices")

    def test_ca_and_trust_page_over_plain_http(self):
        st, h, body = self.plain("GET", "/ca.crt")
        self.assertEqual(st, 200)
        self.assertIn(b"BEGIN CERTIFICATE", body)
        self.assertNotIn(b"PRIVATE", body)
        st, _, page = self.plain("GET", "/trust")
        self.assertEqual(st, 200)
        fp = ssl.PEM_cert_to_DER_cert(open(f"{self.tmp}/ca.crt").read())
        import hashlib
        self.assertIn(hashlib.sha256(fp).hexdigest().upper()[:2].encode(), page)
        self.assertNotIn(b"{{FINGERPRINT}}", page)

    def test_no_password_over_plain_http(self):
        body = json.dumps({"password": "correct horse battery"})
        st, _, out = self.plain("POST", "/api/login", body, {"Content-Type": "application/json",
                                                              "X-Dazfire-Request": "1"})
        self.assertEqual(st, 403)
        self.assertIn(b"https", out)

    def test_login_cookie_is_secure(self):
        body = json.dumps({"password": "correct horse battery"})
        st, h, _ = self.https("POST", "/api/login", body, {"Content-Type": "application/json",
                                                           "X-Dazfire-Request": "1"})
        self.assertEqual(st, 200)
        self.assertIn("Secure", h["Set-Cookie"])
        self.assertIn("HttpOnly", h["Set-Cookie"])

    def test_silent_client_does_not_block_others(self):
        idle = socket.create_connection(("127.0.0.1", self.port))   # connects, says nothing
        try:
            t = time.time()
            st, _, _ = self.https("GET", "/login")
            self.assertEqual(st, 200)
            self.assertLess(time.time() - t, 5)
        finally:
            idle.close()

    def test_ca_cannot_vouch_for_other_sites(self):
        """Name constraints: a certificate for another website, signed with the home CA's
        own key, is still rejected by a client that trusts the home CA."""
        rogue_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        rogue_ctx.load_cert_chain(f"{self.tmp}/rogue.crt", f"{self.tmp}/rogue.key")
        ls = socket.socket()
        ls.bind(("127.0.0.1", 0))
        ls.listen(1)

        def serve():
            try:
                conn, _ = ls.accept()
                rogue_ctx.wrap_socket(conn, server_side=True).close()
            except (OSError, ssl.SSLError):
                pass
        threading.Thread(target=serve, daemon=True).start()
        with self.assertRaises(ssl.SSLCertVerificationError):
            self.cctx.wrap_socket(socket.create_connection(ls.getsockname(), timeout=5),
                                  server_hostname="www.example.com")
        ls.close()

    def test_api_key_never_over_plain_http(self):
        """Even on a box without HTTPS, the AI settings (which carry a key) are refused."""
        plain = web.DualServer(("127.0.0.1", 0), web.Handler)
        threading.Thread(target=plain.serve_forever, daemon=True).start()
        try:
            port = plain.server_address[1]
            c = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
            hdr = {"Host": "10.10.10.1", "Content-Type": "application/json", "X-Dazfire-Request": "1"}
            c.request("POST", "/api/login", json.dumps({"password": "correct horse battery"}), hdr)
            r = c.getresponse()
            cookie = r.getheader("Set-Cookie").split(";")[0]
            r.read()
            self.assertNotIn("Secure", r.getheader("Set-Cookie"))
            c.request("POST", "/api/ai/settings", json.dumps({"preset": "chatgpt", "key": "sk-xxxxxxxxxxxxxxxxxxxx"}),
                      {**hdr, "Cookie": cookie})
            r = c.getresponse()
            self.assertEqual(r.status, 403)
            self.assertIn(b"HTTPS", r.read())
        finally:
            plain.shutdown()

    def test_tls_off_when_no_certificate(self):
        from dazfire.config import Config
        conf = os.path.join(self.tmp, "c2.conf")
        with open(conf, "w") as f:
            f.write(f"[paths]\ndb = {self.tmp}/main.db\n[web]\ntls_cert = {self.tmp}/none.crt\n"
                    f"tls_key = {self.tmp}/none.key\n")
        self.assertIsNone(web.tls_context(Config(conf)))


if __name__ == "__main__":
    unittest.main()
