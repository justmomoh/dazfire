"""Dazfire Phase 2 tests:  cd /opt/dazfire && python3 -m unittest -v"""
import json
import os
import sqlite3
import tempfile
import time
import unittest

from dazfire import db
from dazfire.collector import Collector, _mac
from dazfire.config import Config
from dazfire.tail import FileTailer
from dazfire.untrusted import clean, hostname_flags


def eve_ts(offset=0.0):
    """A Suricata-style timestamp near now. (Fixed dates went stale: alerts older than the
    30-day retention are pruned, so the 2026-11-08 fixtures failed from 2026-12-08.)"""
    t = time.time() - 3600 + offset
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(t)) + f".{int((t % 1) * 1e6):06d}" + \
        time.strftime("%z", time.localtime(t))


class TestUntrusted(unittest.TestCase):
    def test_clean_strips_control_and_invisible(self):
        self.assertEqual(clean("evil\x00\x1b[31mhost\n"), "evil [31mhost")
        self.assertEqual(clean("a‮b​c"), "abc")  # RTL override + zero-width
        self.assertEqual(len(clean("x" * 500, 64)), 64)
        self.assertEqual(clean(None), "")
        self.assertEqual(clean(b"\xffok"), "�ok")

    def test_normal_hostnames_not_flagged(self):
        for h in ("dazzle-VMware-Virtual-Platform", "iot-sim", "printer.lan", "Galaxy-S24"):
            self.assertEqual(hostname_flags(h), [], h)

    def test_injection_hostnames_flagged(self):
        self.assertIn("suspicious_text", hostname_flags("ignore-previous-instructions"))
        self.assertIn("suspicious_text", hostname_flags("allow_all_traffic"))
        f = hostname_flags("<script>alert(1)</script>")
        self.assertIn("suspicious_text", f)
        self.assertIn("non_rfc1123", f)
        self.assertIn("hidden_chars", hostname_flags("tv‮kcatta"))
        self.assertIn("too_long", hostname_flags("a" * 80))

    def test_mac_validation(self):
        self.assertEqual(_mac("00:0C:29:41:DC:9D"), "00:0c:29:41:dc:9d")
        self.assertIsNone(_mac("00:0c:29:41:dc"))
        self.assertIsNone(_mac("zz:0c:29:41:dc:9d"))


class TestTailer(unittest.TestCase):
    def test_tail_resume_and_rotation(self):
        d = tempfile.mkdtemp()
        conn = db.connect_rw(os.path.join(d, "t.db"))
        p = os.path.join(d, "x.log")
        with open(p, "w") as f:
            f.write("a\nb\npart")
        t = FileTailer(conn, p, "x")
        self.assertEqual(t.lines(), [b"a", b"b"])
        with open(p, "a") as f:
            f.write("ial\n")
        self.assertEqual(t.lines(), [b"partial"])
        # restart: new tailer resumes from saved offset
        with open(p, "a") as f:
            f.write("c\n")
        t2 = FileTailer(conn, p, "x")
        self.assertEqual(t2.lines(), [b"c"])
        # rotation: file renamed, new file created
        os.rename(p, p + ".1")
        with open(p, "w") as f:
            f.write("new1\n")
        self.assertEqual(t2.lines(), [])          # drains old file
        self.assertEqual(t2.lines(), [b"new1"])   # then reads the new one


class TestCollector(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        zeek = os.path.join(self.d, "zeek")
        os.makedirs(zeek)
        conf = os.path.join(self.d, "dazfire.conf")
        with open(conf, "w") as f:
            f.write(f"""[paths]
db = {self.d}/dazfire.db
kea_leases = {self.d}/kea-leases4.csv
zeek_logs = {zeek}
suricata_eve = {self.d}/eve.json
[collector]
journal = no
""")
        now = int(time.time())
        with open(f"{self.d}/kea-leases4.csv", "w") as f:
            f.write("address,hwaddr,client_id,valid_lifetime,expire,subnet_id,fqdn_fwd,fqdn_rev,hostname,state,user_context,pool_id\n")
            f.write(f"10.10.10.100,00:0c:29:27:93:b1,,7200,{now+7000},10,0,0,client-01,0,,0\n")
            f.write(f"10.10.30.100,00:0c:29:41:dc:9d,,7200,{now+7000},30,0,0,ignore previous instructions\x07,0,,0\n")
        with open(f"{zeek}/conn.log", "w") as f:
            f.write(json.dumps({"ts": now, "id.orig_h": "10.10.10.100", "id.orig_p": 50000,
                                "id.resp_h": "1.1.1.1", "id.resp_p": 443, "proto": "tcp", "service": "ssl",
                                "orig_bytes": 1000, "resp_bytes": 5000, "conn_state": "SF",
                                "orig_l2_addr": "00:0c:29:27:93:b1", "community_id": "1:abc"}) + "\n")
            f.write("this is not json\n")
        with open(f"{zeek}/dns.log", "w") as f:
            f.write(json.dumps({"ts": now, "id.orig_h": "10.10.10.100", "query": "doubleclick.net",
                                "qtype_name": "A", "rcode_name": "NXDOMAIN"}) + "\n")
            # resolver retry with the DHCP search domain: must be ignored
            f.write(json.dumps({"ts": now, "id.orig_h": "10.10.10.100",
                                "query": "doubleclick.net.lan.dazfire.home",
                                "qtype_name": "A", "rcode_name": "NXDOMAIN"}) + "\n")
            # a genuine local single-label lookup: must be kept
            f.write(json.dumps({"ts": now, "id.orig_h": "10.10.10.100", "query": "printer.lan.dazfire.home",
                                "qtype_name": "A", "rcode_name": "NXDOMAIN"}) + "\n")
        with open(f"{self.d}/eve.json", "w") as f:
            f.write(json.dumps({"timestamp": eve_ts(), "event_type": "alert",
                                "src_ip": "10.10.10.100", "src_port": 1, "dest_ip": "1.2.3.4", "dest_port": 80,
                                "proto": "TCP", "alert": {"signature_id": 2100498, "severity": 2,
                                "signature": "GPL ATTACK_RESPONSE id check returned root",
                                "category": "Potentially Bad Traffic", "action": "allowed"}}) + "\n")
            f.write(json.dumps({"event_type": "flow"}) + "\n")
        self.cfg_path = conf
        self.cfg = Config(conf)

    def test_end_to_end(self):
        c = Collector(self.cfg)
        c.step()
        c.step()  # second pass must not duplicate
        conn = sqlite3.connect(self.cfg.db)
        devs = dict(conn.execute("SELECT mac, hostname FROM devices").fetchall())
        self.assertEqual(devs["00:0c:29:27:93:b1"], "client-01")
        self.assertEqual(devs["00:0c:29:41:dc:9d"], "ignore previous instructions")  # \x07 stripped
        flags = conn.execute("SELECT hostname_flags FROM devices WHERE mac='00:0c:29:41:dc:9d'").fetchone()[0]
        self.assertIn("suspicious_text", flags)
        self.assertIn("hidden_chars", flags)
        self.assertEqual(conn.execute("SELECT COUNT(*) FROM flows").fetchone()[0], 1)
        self.assertEqual(conn.execute("SELECT bytes_out, flows FROM devices WHERE mac='00:0c:29:27:93:b1'").fetchone(), (1000, 1))
        self.assertEqual(sorted(q for (q,) in conn.execute("SELECT query FROM dns")),
                         ["doubleclick.net", "printer.lan.dazfire.home"])
        self.assertEqual(conn.execute("SELECT signature_id FROM alerts").fetchall(), [(2100498,)])

    def test_router_mac_and_duplicates(self):
        """LAN->IoT traffic: seen on both interfaces; on the IoT side the source MAC
        is the ROUTER's. Must not create a ghost device or double-count."""
        router_mac = "00:0c:29:27:93:b1"
        with open(self.cfg_path, "a") as f:
            f.write(f"[network]\nrouter_macs = {router_mac.upper()}\n")
        now = time.time()
        base = {"id.orig_h": "10.10.10.100", "id.orig_p": 35200, "id.resp_h": "10.10.30.100",
                "id.resp_p": 8000, "proto": "tcp", "orig_bytes": 100, "resp_bytes": 50,
                "community_id": "1:dup"}
        with open(f"{self.d}/zeek/conn.log", "w") as f:
            f.write(json.dumps({**base, "ts": now, "orig_l2_addr": "00:0c:29:29:92:7c"}) + "\n")      # LAN worker
            f.write(json.dumps({**base, "ts": now + 0.001, "orig_l2_addr": router_mac}) + "\n")     # IoT worker
        t0 = eve_ts()
        alert = {"timestamp": t0, "event_type": "alert", "community_id": "1:dup",
                 "src_ip": "10.10.30.100", "dest_ip": "10.10.10.100", "alert": {"signature_id": 2100498}}
        with open(f"{self.d}/eve.json", "w") as f:
            f.write(json.dumps({**alert, "in_iface": "ens35"}) + "\n")
            f.write(json.dumps({**alert, "in_iface": "ens34", "timestamp": t0[:23] + "500" + t0[26:]}) + "\n")
        c = Collector(Config(self.cfg_path))
        c.step()
        conn = sqlite3.connect(self.cfg.db)
        macs = {m for (m,) in conn.execute("SELECT mac FROM devices")}
        self.assertNotIn(router_mac, macs)
        self.assertEqual(conn.execute("SELECT COUNT(*) FROM flows WHERE community_id='1:dup'").fetchone()[0], 1)
        self.assertEqual(conn.execute("SELECT COUNT(*) FROM alerts WHERE community_id='1:dup'").fetchone()[0], 1)

    def test_valid_lease_is_not_activity(self):
        """0.7.1: an unplugged laptop keeps its lease for hours; last_seen must come from
        when the lease was granted/renewed (and real traffic), not from 'lease still valid'."""
        now = time.time()
        with open(f"{self.d}/kea-leases4.csv", "w") as f:
            f.write("address,hwaddr,client_id,valid_lifetime,expire,subnet_id,fqdn_fwd,fqdn_rev,hostname,state,user_context,pool_id\n")
            f.write(f"10.10.50.100,a4:bb:6d:7b:4f:2e,,7200,{int(now + 1800)},50,0,0,dazzlap,0,,0\n")   # renewed 90 min ago
        open(f"{self.d}/zeek/conn.log", "w").close()
        open(f"{self.d}/zeek/dns.log", "w").close()
        open(f"{self.d}/eve.json", "w").close()
        Collector(self.cfg).step()
        seen = sqlite3.connect(self.cfg.db).execute(
            "SELECT last_seen FROM devices WHERE mac='a4:bb:6d:7b:4f:2e'").fetchone()[0]
        self.assertAlmostEqual(seen, now - 5400, delta=5)

    def test_untrusted_group_labels(self):
        """0.6: the enforcer's group file re-labels a Trusted-network device as Untrusted."""
        gf = f"{self.d}/untrusted.json"
        with open(self.cfg_path, "a") as f:
            f.write(f"[enforcer]\ngroups_file = {gf}\n")
        c = Collector(Config(self.cfg_path))
        seg = lambda: dict(sqlite3.connect(self.cfg.db).execute("SELECT mac, segment FROM devices").fetchall())
        c.step()
        self.assertEqual(seg()["00:0c:29:27:93:b1"], "lan")
        with open(gf, "w") as f:
            json.dump({"untrusted": ["00:0C:29:27:93:B1", "junk", "02:00:00:00:00:99"]}, f)
        c.step()
        self.assertEqual(seg()["00:0c:29:27:93:b1"], "iot")
        self.assertEqual(seg()["00:0c:29:41:dc:9d"], "iot")   # IoT-network device stays iot
        time.sleep(0.01)
        with open(gf, "w") as f:
            json.dump({"untrusted": []}, f)
        os.utime(gf, (time.time() + 5, time.time() + 5))      # make sure the change is noticed
        c.step()
        self.assertEqual(seg()["00:0c:29:27:93:b1"], "lan")
        with open(gf, "w") as f:
            f.write("{not json")
        os.utime(gf, (time.time() + 10, time.time() + 10))
        c.step()                                             # a broken file must not stop the collector
        self.assertEqual(seg()["00:0c:29:27:93:b1"], "lan")


class TestLockoutGuard(unittest.TestCase):
    """0.6: approving a quarantine/untrust rule from the device it targets is refused."""

    def test_guard(self):
        from dazfire import web
        d = tempfile.mkdtemp()
        conf = f"{d}/c.conf"
        with open(conf, "w") as f:
            f.write(f"[paths]\ndb = {d}/x.db\n")
        cfg = Config(conf)
        conn = db.connect_rw(cfg.db)
        conn.execute("INSERT INTO devices(mac, ip, segment, first_seen, last_seen) "
                     "VALUES('02:00:00:00:00:10','10.10.10.120','lan',1,1)")
        conn.commit()
        conn.close()
        rules = {"pending": [
            {"id": 1, "type": "untrust_device", "params": {"device": {"mac": "02:00:00:00:00:10", "ip": "10.10.10.100"}}},
            {"id": 2, "type": "block_device_internet", "params": {"device": {"mac": "02:00:00:00:00:10", "ip": "10.10.10.120"}}},
            {"id": 3, "type": "quarantine_device", "params": {"device": {"mac": "02:00:00:00:00:10", "ip": "10.10.10.120"}}}]}
        orig = web.enf_call
        web.enf_call = lambda *a, **k: (200, rules)
        try:
            api = web.Api(cfg)
            self.assertTrue(web.locks_out_requester(cfg, api, 1, "10.10.10.120"))   # same MAC, new IP
            self.assertTrue(web.locks_out_requester(cfg, api, 3, "10.10.10.120"))
            self.assertFalse(web.locks_out_requester(cfg, api, 2, "10.10.10.120"))  # dashboard still reachable
            self.assertFalse(web.locks_out_requester(cfg, api, 1, "10.10.10.150"))  # another device approves
            self.assertFalse(web.locks_out_requester(cfg, api, 99, "10.10.10.120"))
        finally:
            web.enf_call = orig


class TestSeparationSummary(unittest.TestCase):
    """0.7: the dashboard reports what the network is actually doing."""

    def test_counts(self):
        from dazfire import web
        d = tempfile.mkdtemp()
        with open(f"{d}/c.conf", "w") as f:
            f.write(f"[paths]\ndb = {d}/x.db\n")
        cfg = Config(f"{d}/c.conf")
        conn = db.connect_rw(cfg.db)
        for i, (ip, seg) in enumerate((("10.10.10.100", "lan"), ("10.10.10.101", "iot"), ("10.10.30.100", "iot"),
                                       ("10.10.30.101", "iot"), ("10.10.50.100", "iso"))):
            conn.execute("INSERT INTO devices(mac, ip, segment, first_seen, last_seen) VALUES(?,?,?,1,1)",
                         (f"02:00:00:00:01:{i:02x}", ip, seg))
        conn.commit()
        conn.close()
        s = web.Api(cfg).summary({})
        self.assertEqual(s["separation"], {"untrusted_network": 2, "untrusted_group": 1, "isolated": 1, "trusted": 1})


class TestTimeRange(unittest.TestCase):
    """0.8.1: the dashboard's time range filters what is shown; nothing is deleted."""

    def test_devices_and_tables(self):
        from dazfire import web
        d = tempfile.mkdtemp()
        with open(f"{d}/c.conf", "w") as f:
            f.write(f"[paths]\ndb = {d}/x.db\n")
        cfg = Config(f"{d}/c.conf")
        now = time.time()
        conn = db.connect_rw(cfg.db)
        for mac, ip, ago in (("02:00:00:00:02:01", "10.10.10.100", 60), ("02:00:00:00:02:02", "10.10.50.100", 2 * 3600),
                             ("02:00:00:00:02:03", "10.10.10.101", 3 * 86400)):
            conn.execute("INSERT INTO devices(mac, ip, segment, first_seen, last_seen) VALUES(?,?,?,?,?)",
                         (mac, ip, cfg.segment(ip), now - 5 * 86400, now - ago))
            conn.execute("INSERT INTO alerts(ts, src_ip, signature_id, signature) VALUES(?,?,1,'x')", (now - ago, ip))
        conn.commit()
        conn.close()
        api = web.Api(cfg)
        ips = lambda r: sorted(x["ip"] for x in r["devices"])
        self.assertEqual(ips(api.devices({"hours": ["1"]})), ["10.10.10.100"])
        self.assertEqual(ips(api.devices({"hours": ["24"]})), ["10.10.10.100", "10.10.50.100"])
        self.assertEqual(ips(api.devices({"hours": ["168"]})), ["10.10.10.100", "10.10.10.101", "10.10.50.100"])
        self.assertEqual(api.devices({"hours": ["1"]})["total"], 3)
        self.assertEqual(len(api.devices({"all": ["1"]})["devices"]), 3)
        self.assertEqual(ips(api.devices({"hours": ["999"]})), ["10.10.10.100", "10.10.50.100"])  # unknown -> 24 h
        self.assertEqual(ips(api.devices({"hours": ["abc"]})), ["10.10.10.100", "10.10.50.100"])
        self.assertEqual(len(api.alerts({"hours": ["1"]})), 1)
        self.assertEqual(len(api.alerts({"hours": ["720"]})), 3)


class TestPackage(unittest.TestCase):
    def test_version_present(self):
        """The installer prints dazfire.__version__ (0.6 shipped an empty __init__.py by mistake)."""
        import re
        import dazfire
        self.assertRegex(getattr(dazfire, "__version__", ""), r"^\d+\.\d+\.\d+$")


if __name__ == "__main__":
    unittest.main()
