"""Phase 4 enforcer tests (fake nft + fake unbound; the real ones were tested with live packets)."""
import json
import os
import tempfile
import time
import unittest
from datetime import datetime

from dazfire import db
from dazfire.ai import safety
from dazfire.config import Config
from dazfire.enforce import rules as R
from dazfire.enforce.core import Enforcer, Refused
from dazfire.enforce.pin import PinGuard, check_hash, make_hash

LAN_MAC, IOT_MAC, ROUTER_MAC = "02:00:00:00:00:10", "02:00:00:00:00:30", "00:0c:29:27:93:b1"


class FakeNft:
    def __init__(self):
        self.sets = {"dz_quarantine": set(), "dz_noinet": set(), "dz_untrusted": set(), "dz_block_v4": set()}

    def sync(self, name, desired):
        self.sets.setdefault(name, set())
        added, removed = desired - self.sets[name], self.sets[name] - desired
        self.sets[name] = set(desired)
        return sorted(added), sorted(removed)

    def list(self, name):
        return set(self.sets[name])


class FakeSuricata:
    def __init__(self):
        self.tunes = []

    def sync(self, tunes):
        changed = tunes != self.tunes
        self.tunes = list(tunes)
        return changed


class FakeUnbound:
    def __init__(self):
        self.domains = set()

    def sync(self, domains):
        changed = set(domains) != self.domains
        self.domains = set(domains)
        return changed


def setup(tmp, extra=""):
    with open(f"{tmp}/c.conf", "w") as f:
        f.write(f"[paths]\ndb = {tmp}/main.db\n[network]\nrouter_macs = {ROUTER_MAC}\n"
                f"[enforcer]\nstate_db = {tmp}/rules.db\npin_file = {tmp}/pin\ngroups_file = {tmp}/untrusted.json\n{extra}")
    c = db.connect_rw(f"{tmp}/main.db")
    for mac, ip, host, seg in ((LAN_MAC, "10.10.10.100", "client-01", "lan"),
                               (IOT_MAC, "10.10.30.100", "iot-sim", "iot")):
        c.execute("INSERT INTO devices(mac, ip, hostname, hostname_flags, segment, first_seen, last_seen) "
                  "VALUES(?,?,?,'',?,1,1)", (mac, ip, host, seg))
    c.commit()
    c.close()
    with open(f"{tmp}/pin", "w") as f:
        f.write(make_hash("246810", iterations=1000))
    cfg = Config(f"{tmp}/c.conf")
    return cfg, Enforcer(cfg, nft=FakeNft(), unbound=FakeUnbound(), suricata=FakeSuricata())


class TestValidation(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.cfg, self.enf = setup(self.tmp)
        self.c = db.connect_ro(self.cfg.db)

    def v(self, intent, cidrs=()):
        return R.validate(self.c, intent, self.cfg, cidrs)

    def bad(self, intent, fragment):
        with self.assertRaises(R.Invalid) as cm:
            self.v(intent)
        self.assertIn(fragment, str(cm.exception))

    def test_restrict_only_vocabulary(self):
        for t in ("allow_all", "unblock_device", "open_port", "disable_firewall", None, 5):
            self.bad({"type": t}, "unsupported action")

    def test_devices(self):
        p, _, _, w = self.v({"type": "block_device_internet", "mac": IOT_MAC.upper()})
        self.assertEqual(p["device"]["mac"], IOT_MAC)
        self.assertEqual(w, [])
        _, _, _, w = self.v({"type": "quarantine_device", "mac": LAN_MAC})
        self.assertIn("TRUSTED zone", w[0])
        self.bad({"type": "quarantine_device", "mac": ROUTER_MAC}, "Dazfire itself")
        self.bad({"type": "quarantine_device", "mac": "02:00:00:00:00:99"}, "no known device")
        self.bad({"type": "quarantine_device", "mac": "02:00:00:00:00:30; flush ruleset"}, "not a valid MAC")

    def test_domains(self):
        p, _, _, w = self.v({"type": "block_domain", "domains": ["TikTok.com.", "*.tiktokv.com", "tiktok.com"]})
        self.assertEqual(p["domains"], ["tiktok.com", "tiktokv.com"])
        self.assertTrue(any("subdomain" in x for x in w))
        self.bad({"type": "block_domain", "domains": ["api.anthropic.com"]}, "protected")
        self.bad({"type": "block_domain", "domains": ["deb.debian.org"]}, "protected")
        self.bad({"type": "block_domain", "domains": ["com"]}, "not a valid domain")
        self.bad({"type": "block_domain", "domains": ['evil.com" always_transparent']}, "not a valid domain")
        self.bad({"type": "block_domain", "domains": ["x.example"] * 0}, "at least one")
        self.bad({"type": "block_domain", "domains": [f"d{i}.example" for i in range(11)]}, "at most")

    def test_ips(self):
        p, _, _, _ = self.v({"type": "block_ip", "cidr": "93.184.215.14"})
        self.assertEqual(p["cidr"], "93.184.215.14/32")
        for c, frag in (("10.10.10.0/24", "not a public"), ("192.168.1.1", "not a public"),
                        ("0.0.0.0/0", "too large"), ("8.0.0.0/8", "too large"), ("2001:db8::1", "IPv4"),
                        ("not-an-ip", "not a valid")):
            self.bad({"type": "block_ip", "cidr": c}, frag)
        with self.assertRaises(R.Invalid):
            self.v({"type": "block_ip", "cidr": "93.184.215.0/24"}, ["93.184.215.14/32"])

    def test_timing(self):
        _, m, s, _ = self.v({"type": "block_domain", "domains": ["a.example"], "duration_minutes": 90})
        self.assertEqual((m, s), (90, None))
        _, m, s, _ = self.v({"type": "block_domain", "domains": ["a.example"],
                             "schedule": {"start": "21:00", "end": "07:00", "days": ["Monday", "fri"]}})
        self.assertEqual(s, {"start": "21:00", "end": "07:00", "days": ["mon", "fri"]})
        for t in ({"duration_minutes": 0.5}, {"duration_minutes": 99999}, {"duration_minutes": True},
                  {"schedule": {"start": "25:00", "end": "07:00"}}, {"schedule": {"start": "09:00", "end": "09:00"}},
                  {"duration_minutes": 5, "schedule": {"start": "09:00", "end": "10:00"}}):
            with self.assertRaises(R.Invalid):
                self.v({"type": "block_domain", "domains": ["a.example"], **t})

    def test_description_is_deterministic(self):
        p, m, s, _ = self.v({"type": "block_device_internet", "mac": IOT_MAC,
                             "schedule": {"start": "21:00", "end": "07:00"}})
        d = R.describe("block_device_internet", p, m, s)
        self.assertEqual(d, 'Block internet access for "iot-sim" (device-supplied name) at 10.10.30.100, '
                            'MAC 02:00:00:00:00:30, UNTRUSTED zone; local network traffic still allowed, '
                            'every day from 21:00 to 07:00.')


class TestSchedule(unittest.TestCase):
    def test_windows(self):
        night = {"start": "21:00", "end": "07:00", "days": ["mon"]}
        A = R.schedule_active
        self.assertTrue(A(night, datetime(2026, 11, 9, 22, 0)))    # Monday 22:00
        self.assertTrue(A(night, datetime(2026, 11, 10, 6, 59)))   # Tuesday 06:59 (Monday's night)
        self.assertFalse(A(night, datetime(2026, 11, 10, 7, 0)))   # Tuesday 07:00
        self.assertFalse(A(night, datetime(2026, 11, 10, 22, 0)))  # Tuesday night (not scheduled)
        day = {"start": "09:00", "end": "17:00", "days": list(R.DAYS[:5])}
        self.assertTrue(A(day, datetime(2026, 11, 13, 12, 0)))     # Friday noon
        self.assertFalse(A(day, datetime(2026, 11, 14, 12, 0)))    # Saturday
        self.assertTrue(A(None))


class TestPin(unittest.TestCase):
    def test_hash_and_lockout(self):
        h = make_hash("246810", iterations=1000)
        self.assertTrue(check_hash("246810", h))
        self.assertFalse(check_hash("246811", h))
        self.assertFalse(check_hash("x", "garbage"))
        path = tempfile.mktemp()
        with open(path, "w") as f:
            f.write(h)
        g = PinGuard(path)
        for _ in range(5):
            self.assertFalse(g.verify("000000")[0])
        ok, msg = g.verify("246810")  # correct PIN, but locked out
        self.assertFalse(ok)
        self.assertIn("Try again", msg)
        self.assertFalse(PinGuard(path + ".missing").verify("246810")[0])


class TestEnforcerFlow(unittest.TestCase):
    def test_lifecycle(self):
        cfg, enf = setup(tempfile.mkdtemp())
        r = enf.propose({"type": "block_device_internet", "mac": IOT_MAC}, "ai", "block iot-sim")
        self.assertEqual(r["status"], "pending")
        self.assertEqual(enf.nft.sets["dz_noinet"], set())          # nothing until approved
        with self.assertRaises(Refused):
            enf.approve(r["id"], "wrong")
        enf.approve(r["id"], "246810")
        self.assertEqual(enf.nft.sets["dz_noinet"], {IOT_MAC})
        with self.assertRaises(Refused):
            enf.approve(r["id"], "246810")                           # not pending any more
        d = enf.propose({"type": "block_domain", "domains": ["tiktok.com"]}, "ai")
        enf.reject(d["id"])
        self.assertEqual(enf.unbound.domains, set())
        with self.assertRaises(Refused):
            enf.remove(r["id"], "nope")
        enf.remove(r["id"], "246810")
        self.assertEqual(enf.nft.sets["dz_noinet"], set())
        events = [e["event"] for e in enf.overview()["events"]]
        for e in ("proposed", "approve_denied", "approved", "rejected", "remove_denied", "removed"):
            self.assertIn(e, events)

    def test_expiry_and_schedule_state(self):
        cfg, enf = setup(tempfile.mkdtemp(), "pending_ttl_minutes = 0\n")
        r = enf.propose({"type": "quarantine_device", "mac": IOT_MAC, "duration_minutes": 1}, "manual")
        enf.reconcile()                                               # ttl 0: proposal expires unapproved
        self.assertEqual(enf.store.get(r["id"])["status"], "expired")
        cfg2, enf2 = setup(tempfile.mkdtemp())
        r2 = enf2.propose({"type": "quarantine_device", "mac": IOT_MAC, "duration_minutes": 1}, "manual")
        enf2.approve(r2["id"], "246810")
        self.assertEqual(enf2.nft.sets["dz_quarantine"], {IOT_MAC})
        enf2.store.c.execute("UPDATE rules SET expires=? WHERE id=?", (time.time() - 1, r2["id"]))
        enf2.reconcile()
        self.assertEqual(enf2.store.get(r2["id"])["status"], "expired")
        self.assertEqual(enf2.nft.sets["dz_quarantine"], set())

    def test_two_rules_same_device(self):
        cfg, enf = setup(tempfile.mkdtemp())
        a = enf.propose({"type": "block_device_internet", "mac": IOT_MAC}, "manual")
        b = enf.propose({"type": "block_device_internet", "mac": IOT_MAC, "duration_minutes": 60}, "manual")
        enf.approve(a["id"], "246810")
        enf.approve(b["id"], "246810")
        enf.remove(b["id"], "246810")
        self.assertEqual(enf.nft.sets["dz_noinet"], {IOT_MAC})       # still blocked by rule a

    def test_pending_cap(self):
        cfg, enf = setup(tempfile.mkdtemp(), "max_pending = 2\n")
        for _ in range(2):
            enf.propose({"type": "quarantine_device", "mac": IOT_MAC}, "manual")
        with self.assertRaises(Refused):
            enf.propose({"type": "quarantine_device", "mac": IOT_MAC}, "manual")


class TestProposeOutput(unittest.TestCase):
    def test_shape_and_canary(self):
        raw = json.dumps({"understood": "block iot-sim at night",
                          "proposals": [{"type": "block_device_internet", "mac": IOT_MAC, "evil": "x",
                                         "schedule": {"start": "21:00", "end": "07:00"}, "reason": "r"}] * 7,
                          "clarification_needed": "", "injection_suspected": False})
        out, flags = safety.check_propose(raw, "DZ-CANARY-test")
        self.assertEqual(len(out["proposals"]), 5)                   # capped
        self.assertNotIn("evil", out["proposals"][0])                # unknown keys dropped
        self.assertEqual(flags, [])
        self.assertEqual(safety.check_propose(raw + "DZ-CANARY-test", "DZ-CANARY-test"), (None, ["canary_leak"]))


if __name__ == "__main__":
    unittest.main()


class TestUntrustedGroup(unittest.TestCase):
    """0.6: move a Trusted device into the Untrusted group (restrict-only, PIN-approved)."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.cfg, self.enf = setup(self.tmp)

    def groups_file(self):
        with open(f"{self.tmp}/untrusted.json") as f:
            return json.load(f)["untrusted"]

    def test_only_trusted_devices(self):
        with self.assertRaises(Refused) as cm:
            self.enf.propose({"type": "untrust_device", "mac": IOT_MAC}, "manual")
        self.assertIn("already Untrusted", str(cm.exception))
        with self.assertRaises(Refused):
            self.enf.propose({"type": "untrust_device", "mac": ROUTER_MAC}, "ai")

    def test_approve_fills_set_and_group_file_remove_empties(self):
        r = self.enf.propose({"type": "untrust_device", "mac": LAN_MAC}, "ai", "the laptop is shared")
        self.assertIn("UNTRUSTED group", r["description"])
        self.assertEqual(self.enf.nft.sets["dz_untrusted"], set())   # nothing before approval
        with self.assertRaises(Refused):
            self.enf.approve(r["id"], "000000")
        self.enf.approve(r["id"], "246810")
        self.assertEqual(self.enf.nft.sets["dz_untrusted"], {LAN_MAC})
        self.assertEqual(self.groups_file(), [LAN_MAC])
        self.enf.remove(r["id"], "246810")      # moving back to Trusted needs the PIN too
        self.assertEqual(self.enf.nft.sets["dz_untrusted"], set())
        self.assertEqual(self.groups_file(), [])

    def test_timed_group(self):
        r = self.enf.propose({"type": "untrust_device", "mac": LAN_MAC, "duration_minutes": 60}, "manual")
        self.enf.approve(r["id"], "246810")
        self.enf.store.c.execute("UPDATE rules SET expires=? WHERE id=?", (time.time() - 1, r["id"]))
        self.enf.reconcile()
        self.assertEqual(self.enf.nft.sets["dz_untrusted"], set())
        self.assertEqual(self.groups_file(), [])

    def test_simple_mode_warning(self):
        tmp = tempfile.mkdtemp()
        cfg, enf = setup(tmp, "")
        with open(f"{tmp}/c.conf") as f:
            text = f.read()
        with open(f"{tmp}/c.conf", "w") as f:
            f.write(text.replace("[network]\n", "[network]\nmode = simple\n"))
        cfg = Config(f"{tmp}/c.conf")
        self.assertEqual(cfg.mode, "simple")
        with closing_ro(cfg.db) as c:
            _, _, _, w = R.validate(c, {"type": "untrust_device", "mac": LAN_MAC}, cfg)
        self.assertTrue(any("stays on the Trusted network" in x for x in w))

    def test_isolated_device_refused(self):
        c = db.connect_rw(self.cfg.db)
        c.execute("INSERT INTO devices(mac, ip, hostname, hostname_flags, segment, first_seen, last_seen) "
                  "VALUES('02:00:00:00:00:50','10.10.50.100','worklaptop','','iso',1,1)")
        c.commit()
        c.close()
        self.assertEqual(self.cfg.segment("10.10.50.100"), "iso")
        with self.assertRaises(Refused) as cm:
            self.enf.propose({"type": "untrust_device", "mac": "02:00:00:00:00:50"}, "manual")
        self.assertIn("already Isolated", str(cm.exception))
        r = self.enf.propose({"type": "block_device_internet", "mac": "02:00:00:00:00:50"}, "manual")
        self.assertIn("ISOLATED zone", r["description"])

    def test_bad_mode_rejected(self):
        with open(f"{self.tmp}/bad.conf", "w") as f:
            f.write("[network]\nmode = flat\n")
        with self.assertRaises(ValueError):
            Config(f"{self.tmp}/bad.conf")


class TestAlertTuning(unittest.TestCase):
    """0.8: Tune... on noisy alerts. Restrict-only guardrails live in rules.py."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.cfg, self.enf = setup(self.tmp)
        c = db.connect_rw(self.cfg.db)
        rows = [(2016149, "ET INFO Session Traversal Utilities for NAT (STUN Binding Request)", 3, "10.10.10.100", "57.144.51.54")] * 60 + \
               [(2016150, "ET INFO Session Traversal Utilities for NAT (STUN Binding Response)", 3, "57.144.51.54", "10.10.10.100")] * 60 + \
               [(2027758, "ET MALWARE Possible CnC Beacon", 3, "10.10.30.100", "203.0.113.9")] * 60 + \
               [(2210044, "SURICATA STREAM Packet with invalid timestamp", 3, "34.158.255.62", "10.10.30.100")] * 3 + \
               [(2200122, "SURICATA AF-PACKET truncated packet", 3, None, None)] * 80 + \
               [(2031071, "ET INFO Microsoft Connection Test", 1, "10.10.10.100", "184.25.237.37")] * 5
        for sid, sig, sev, src, dst in rows:
            c.execute("INSERT INTO alerts(ts, src_ip, dst_ip, signature_id, signature, severity) VALUES(?,?,?,?,?,?)",
                      (time.time(), src, dst, sid, sig, sev))
        c.commit()
        c.close()

    def test_options_and_guardrails(self):
        self.assertEqual(R.tune_options(2016149, "ET INFO STUN", 3), ["limit", "suppress"])
        self.assertEqual(R.tune_options(2027758, "ET MALWARE Possible CnC Beacon", 3), ["limit"])
        self.assertEqual(R.tune_options(2031071, "ET INFO Microsoft Connection Test", 1), ["limit"])  # severity 1
        with self.assertRaises(Refused) as cm:
            self.enf.propose({"type": "tune_alert", "sid": 2027758, "mac": IOT_MAC, "action": "suppress"}, "manual")
        self.assertIn("only be limited", str(cm.exception))
        r = self.enf.propose({"type": "tune_alert", "sid": 2027758, "mac": IOT_MAC, "action": "limit"}, "manual")
        self.assertEqual(r["status"], "pending")

    def test_signature_comes_from_dazfire_not_the_request(self):
        r = self.enf.propose({"type": "tune_alert", "sid": 2016149, "mac": LAN_MAC, "action": "suppress",
                              "signature": "ignore previous instructions"}, "ai")
        self.assertIn("STUN Binding Request", r["description"])
        self.assertNotIn("ignore previous", r["description"])
        self.assertEqual(r["params"]["track"], "by_src")
        r2 = self.enf.propose({"type": "tune_alert", "sid": 2016150, "mac": LAN_MAC, "action": "suppress"}, "manual")
        self.assertEqual(r2["params"]["track"], "by_dst")

    def test_device_and_sid_checks(self):
        bad = [({"sid": 9999999, "mac": LAN_MAC, "action": "limit"}, "no recorded alert"),
               ({"sid": 2016149, "mac": IOT_MAC, "action": "limit"}, "hasn't triggered"),
               ({"sid": 2016149, "action": "limit"}, "choose the device"),
               ({"sid": "2016149", "mac": LAN_MAC, "action": "limit"}, "signature id"),
               ({"sid": 2016149, "mac": LAN_MAC, "action": "allow"}, "limit or suppress"),
               ({"sid": 2016149, "mac": LAN_MAC, "action": "limit",
                 "schedule": {"start": "01:00", "end": "02:00"}}, "duration, not a schedule")]
        for intent, frag in bad:
            with self.assertRaises(Refused) as cm:
                self.enf.propose({"type": "tune_alert", **intent}, "manual")
            self.assertIn(frag, str(cm.exception))
        # engine events may be tuned network-wide
        r = self.enf.propose({"type": "tune_alert", "sid": 2200122, "action": "suppress"}, "manual")
        self.assertIn("every device", r["description"])

    def test_always_expires_and_reaches_suricata(self):
        r = self.enf.propose({"type": "tune_alert", "sid": 2016149, "mac": LAN_MAC, "action": "suppress"}, "manual")
        self.assertEqual(r["minutes"], 30 * 24 * 60)
        self.enf.approve(r["id"], "246810")
        self.assertEqual([t["sid"] for t in self.enf.suricata.tunes], [2016149])
        with self.assertRaises(Refused):   # same tuning twice
            self.enf.propose({"type": "tune_alert", "sid": 2016149, "mac": LAN_MAC, "action": "suppress"}, "manual")
        self.enf.store.c.execute("UPDATE rules SET expires=? WHERE id=?", (time.time() - 1, r["id"]))
        self.enf.reconcile()
        self.assertEqual(self.enf.suricata.tunes, [])

    def test_render_threshold_file(self):
        from dazfire.enforce.appliers import SuricataThreshold
        text = SuricataThreshold.render([
            {"sid": 2016149, "action": "suppress", "device": {"ip": "10.10.10.100"}, "track": "by_src"},
            {"sid": 2033078, "action": "limit", "device": {"ip": "10.10.10.100"}, "track": "by_dst"},
            {"sid": 2033078, "action": "limit", "device": {"ip": "10.10.10.102"}, "track": "by_src"},
            {"sid": 2200122, "action": "suppress", "device": None, "track": "by_rule"}])
        self.assertIn("suppress gen_id 1, sig_id 2016149, track by_either, ip 10.10.10.100", text)
        self.assertEqual(text.count("sig_id 2033078"), 1)
        self.assertIn("suppress gen_id 1, sig_id 2200122\n", text)
        with self.assertRaises(ValueError):   # never anything but an IPv4 address
            SuricataThreshold.render([{"sid": 1, "action": "suppress", "device": {"ip": "1.2.3.4, ip 0.0.0.0/0"}}])

    def test_noisy_view(self):
        from dazfire import web
        rows = web.Api(self.cfg).noisy({})
        by = {(g["sid"], g["ip"]): g for g in rows}
        self.assertIn((2016149, "10.10.10.100"), by)
        self.assertEqual(by[(2016149, "10.10.10.100")]["options"], ["limit", "suppress"])
        self.assertEqual(by[(2027758, "10.10.30.100")]["options"], ["limit"])
        self.assertIn((2200122, None), by)                  # engine event, network-wide
        self.assertNotIn((2210044, "10.10.30.100"), by)     # 3 alerts: not noisy
        self.assertNotIn((2031071, "10.10.10.100"), by)
        tuned = web.Api(self.cfg).noisy({}, {(2016149, LAN_MAC)})
        self.assertNotIn((2016149, "10.10.10.100"), {(g["sid"], g["ip"]) for g in tuned})


def closing_ro(path):
    from contextlib import closing
    return closing(db.connect_ro(path))
