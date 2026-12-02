"""0.10: who may reach Dazfire itself (dashboard/SSH allowlist, remote access)."""
import os
import sqlite3
import stat
import tempfile
import unittest

from dazfire import access as A
from dazfire import db


class TestAccess(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.conf = f"{self.d}/nftables.conf"
        with open(self.conf, "w") as f:
            f.write('define WAN = "eno2"\ndefine LAN     = "br-trusted"\n')
        self.db = f"{self.d}/x.db"
        db.connect_rw(self.db).close()
        c = sqlite3.connect(self.db)
        c.execute("INSERT INTO devices(mac, ip, hostname, segment, first_seen, last_seen) "
                  "VALUES('18:26:49:04:26:80','10.10.10.100','dazzlap','lan',1,5)")
        c.commit()
        c.close()
        self.nftlog = f"{self.d}/nft.log"
        self.fake_nft = f"{self.d}/nft"
        with open(self.fake_nft, "w") as f:
            f.write(f"#!/bin/sh\ncat >> {self.nftlog}\n")
        os.chmod(self.fake_nft, 0o755)

    def test_render(self):
        st = {"admin_devices": [], "admin_enforced": True, "remote": False}
        self.assertEqual(A.render(st, "br-trusted").count("add element"), 0)   # empty list: never enforced
        st = {"admin_devices": [{"mac": "18:26:49:04:26:80", "name": "x"}], "admin_enforced": False, "remote": True}
        t = A.render(st, "br-trusted")
        self.assertIn("dz_admin { 18:26:49:04:26:80 }", t)
        self.assertNotIn("dz_admin_on", t)
        self.assertIn('dz_remote_if { "tailscale0" }', t)
        st["admin_enforced"] = True
        self.assertIn('dz_admin_on { "br-trusted" }', A.render(st, "br-trusted"))

    def test_apply_writes_file_and_live_sets(self):
        st = {"admin_devices": [{"mac": "18:26:49:04:26:80", "name": "laptop"}], "admin_enforced": True,
              "remote": False}
        path = f"{self.d}/fw/access.nft"
        A.apply(st, path=path, conf=self.conf, nft=self.fake_nft)
        self.assertTrue(os.path.exists(path))
        self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o644)
        live = open(self.nftlog).read()
        self.assertTrue(live.startswith("flush set inet filter dz_admin\n"))
        self.assertIn("flush set inet filter dz_remote_if", live)     # turning remote off empties it
        self.assertIn('dz_admin_on { "br-trusted" }', live)

    def test_resolve(self):
        self.assertEqual(A.resolve("10.10.10.100", self.db), ("18:26:49:04:26:80", "dazzlap"))
        self.assertEqual(A.resolve("18:26:49:04:26:80", self.db)[0], "18:26:49:04:26:80")
        self.assertEqual(A.resolve("AA:BB:CC:DD:EE:FF".lower(), self.db), ("aa:bb:cc:dd:ee:ff", ""))
        for bad in ("10.10.10.99", "laptop", "1.2.3.4; rm -rf /", "aa:bb"):
            with self.assertRaises(A.AccessError):
                A.resolve(bad, self.db)

    def test_ssh_lockout_detection(self):
        old = os.environ.get("SSH_CONNECTION")
        os.environ["SSH_CONNECTION"] = "10.10.10.100 52000 10.10.10.1 22"
        try:
            self.assertEqual(A.ssh_client_mac(self.db), "18:26:49:04:26:80")
            os.environ["SSH_CONNECTION"] = "10.10.99.100 52000 10.10.99.1 22"   # management laptop
            self.assertIsNone(A.ssh_client_mac(self.db))
        finally:
            if old is None:
                os.environ.pop("SSH_CONNECTION", None)
            else:
                os.environ["SSH_CONNECTION"] = old

    def test_load_ignores_junk(self):
        p = f"{self.d}/access.json"
        with open(p, "w") as f:
            f.write('{"admin_devices": [{"mac": "not-a-mac"}, {"mac": "18:26:49:04:26:80"}], "remote": 1}')
        st = A.load(p)
        self.assertEqual([d["mac"] for d in st["admin_devices"]], ["18:26:49:04:26:80"])
        self.assertTrue(st["remote"])
        self.assertFalse(st["admin_enforced"])
        with open(p, "w") as f:
            f.write("{broken")
        self.assertEqual(A.load(p)["admin_devices"], [])

    def test_lan_if_required(self):
        with open(self.conf, "w") as f:
            f.write("flush ruleset\n")
        with self.assertRaises(A.AccessError):
            A.lan_if(self.conf)


if __name__ == "__main__":
    unittest.main()
