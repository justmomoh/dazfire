"""Phase 5: DoH/DoT bypass protection. No network, no root."""
import importlib.util
import ipaddress
import json
import os
import tempfile
import types
import unittest

from dazfire import doh

HERE = os.path.dirname(os.path.abspath(__file__))
KIT = os.path.normpath(os.path.join(HERE, "..", "..", ".."))


def ok(stdout=""):
    return types.SimpleNamespace(returncode=0, stdout=stdout, stderr="")


def bad(msg):
    return types.SimpleNamespace(returncode=1, stdout="", stderr=msg)


class Cfg:
    def __init__(self, d, **kw):
        self.doh_ip_sources = ["https://ips"]
        self.doh_domain_sources = ["https://doms"]
        self.doh_block_relay = False
        self.doh_max_ips = 20000
        self.doh_max_domains = 50000
        self.doh_min_keep_ratio = 0.5
        self.doh_state_dir = d
        self.doh_unbound_file = os.path.join(d, "zz-doh.conf")
        self.doh_lan_policy = "log"
        self.__dict__.update(kw)


class TestParsing(unittest.TestCase):
    def test_ip_list_accepts_plain_and_cidr_with_comments(self):
        nets, rej = doh.parse_ip_list("1.2.3.4   # dns.example\n5.6.7.0/24\n\n# c\n")
        self.assertEqual(nets, {ipaddress.IPv4Network("1.2.3.4/32"), ipaddress.IPv4Network("5.6.7.0/24")})
        self.assertEqual(rej, 0)

    def test_ip_list_rejects_injection_and_junk(self):
        hostile = ("1.2.3.4 } ; flush ruleset\n"
                   "1.2.3.4, 5.6.7.8\n"
                   'add element inet filter dz_doh_v4 { 0.0.0.0/0 }\n'
                   "999.1.1.1\n::1\nexample.com\n1.2.3.4/33\n")
        nets, rej = doh.parse_ip_list(hostile)
        self.assertEqual(nets, set())
        self.assertEqual(rej, 7)

    def test_domain_formats(self):
        doms, rej = doh.parse_domain_list(
            "dns.example.net\n*.doh.example.org\n||x.example.com^\n0.0.0.0 h.example.io\n# c\n! adblock comment\n")
        self.assertEqual(doms, {"dns.example.net", "doh.example.org", "x.example.com", "h.example.io"})
        self.assertEqual(rej, 0)

    def test_domain_rejects_unbound_injection(self):
        doms, rej = doh.parse_domain_list(
            'evil.com." always_nxdomain\n'
            'x.com\ninclude: "/etc/shadow"\n'
            "a.com local-data\nnodot\nUPPER.Example.COM\n")
        self.assertEqual(doms, {"x.com", "upper.example.com"})
        self.assertEqual(rej, 4)


class TestGuards(unittest.TestCase):
    def nets(self, *a):
        return {ipaddress.IPv4Network(x) for x in a}

    def test_drops_private_wide_cdn_and_protected(self):
        kept, why = doh.filter_ips(self.nets(
            "8.8.8.8", "10.0.0.1", "192.168.1.0/24", "100.64.0.1",   # public, private x2, CGNAT
            "9.0.0.0/8",                                             # far too wide
            "104.16.248.249",                                        # Cloudflare CDN (in dibdot's list)
            "151.101.1.1",                                           # Fastly (raw.githubusercontent)
            "160.79.104.10"),                                        # pretend api.anthropic.com
            protected_ips={"160.79.104.10"})
        self.assertEqual(kept, [ipaddress.IPv4Network("8.8.8.8/32")])
        self.assertEqual(why["not a public address"], 3)
        self.assertEqual(why["wider than /24"], 1)
        self.assertEqual(why["shared CDN range"], 2)
        self.assertEqual(why["Dazfire depends on it"], 1)

    def test_overlaps_are_collapsed_for_nft_interval_sets(self):
        kept, _ = doh.filter_ips(self.nets("45.90.28.0/24", "45.90.28.5", "45.90.29.0/24"))
        self.assertEqual(kept, [ipaddress.IPv4Network("45.90.28.0/23")])

    def test_seeds_survive_guards(self):
        kept, why = doh.filter_ips({ipaddress.IPv4Network(s) for s in doh.SEED_IPS})
        self.assertEqual(sum(why.values()), 0)
        self.assertEqual(sum(n.num_addresses for n in kept), len(set(doh.SEED_IPS)))

    def test_domain_guard_blocks_parents_of_protected(self):
        kept, dropped = doh.filter_domains(
            {"dns.google", "google.com", "github.com", "com.github.com", "githubusercontent.com",
             "api.anthropic.com", "debian.org", "cloudflare-dns.com", "icloud.com", "com",
             # found with the real HaGeZi list: DoH endpoints under major sites must stay blockable
             "dns.google.com", "doh.dns.apple.com", "dns.cloudflare.com",
             # Private Relay follows its own setting
             "mask.icloud.com", "mask-canary.icloud.com"})
        self.assertEqual(kept, {"dns.google", "cloudflare-dns.com", "dns.google.com",
                                "doh.dns.apple.com", "dns.cloudflare.com"})
        self.assertEqual(dropped, 10)

    def test_shrink_check(self):
        self.assertIsNone(doh.check_shrink(900, 1000, 0.5))
        self.assertIsNone(doh.check_shrink(10, 0, 0.5))
        self.assertIn("keeping the old one", doh.check_shrink(100, 1000, 0.5))


class TestRendering(unittest.TestCase):
    def test_nft_render_and_chunking(self):
        nets = [ipaddress.IPv4Network(f"8.{i // 256}.{i % 256}.1") for i in range(600)]
        out = doh.render_nft(nets)
        stmts = [ln for ln in out.splitlines() if ln.startswith("add element")]
        self.assertEqual(len(stmts), 3)
        self.assertNotIn("/32", out)
        live = doh.render_nft_live(nets)
        self.assertTrue(live.startswith("flush set inet filter dz_doh_v4\nadd element"))

    def test_nft_render_refuses_unsafe_value(self):
        class Evil:
            prefixlen = 24
            def __str__(self):
                return "1.2.3.0/24 } ; flush ruleset"
        with self.assertRaises(ValueError):
            doh.render_nft([Evil()])

    def test_unbound_render(self):
        out = doh.render_unbound({"b.example", "a.example"})
        self.assertIn('local-zone: "a.example." always_nxdomain', out)
        self.assertLess(out.index("a.example"), out.index("b.example"))
        with self.assertRaises(ValueError):
            doh.render_unbound({'x.com." static\n  include: "/x'})


class TestUpdater(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.cfg = Cfg(self.d)
        self.calls = []
        self.results = {}

    def run_cmd(self, cmd, **kw):
        self.calls.append(cmd)
        return self.results.get(cmd[0] + ("-c" if "-c" in cmd else ""), ok())

    def make(self, ips="5.5.5.5\n6.6.6.6\n", doms="dns.example.net\n", fail=()):
        def fetch(url):
            if url in fail:
                raise OSError("unreachable")
            return {"https://ips": ips, "https://doms": doms}[url]
        return doh.Updater(self.cfg, fetch=fetch, resolve=lambda hosts: set(), run=self.run_cmd,
                           nft=("nft",), checkconf=("unbound-checkconf",), restart_unbound=("restart",))

    def status(self):
        with open(os.path.join(self.d, "status.json")) as f:
            return json.load(f)

    def test_happy_path(self):
        self.assertTrue(self.make().update())
        nft = open(os.path.join(self.d, "doh-v4.nft")).read()
        self.assertIn("5.5.5.5", nft)
        self.assertIn("8.8.8.8", nft)            # seed always included
        unb = open(self.cfg.doh_unbound_file).read()
        self.assertIn('"use-application-dns.net."', unb)
        self.assertIn('"dns.example.net."', unb)
        self.assertNotIn("mask.icloud.com", unb)   # opt-in only
        st = self.status()
        self.assertEqual(st["ips"]["count"], len(doh.SEED_IPS) + 2)   # addresses, not merged ranges
        self.assertEqual(st["last_errors"], [])
        self.assertIn(["nft", "-c", "-f", "/etc/nftables.conf"], self.calls)
        self.assertFalse(os.path.exists(os.path.join(self.d, ".live.nft")))

    def test_icloud_relay_opt_in(self):
        self.cfg.doh_block_relay = True
        self.make().update()
        self.assertIn("mask.icloud.com", open(self.cfg.doh_unbound_file).read())

    def test_nft_check_failure_rolls_back(self):
        self.make().update()
        before = open(os.path.join(self.d, "doh-v4.nft")).read()
        self.results["nft-c"] = bad("syntax error")
        self.assertFalse(self.make(ips="7.7.7.7\n5.5.5.5\n6.6.6.6\n").update())
        self.assertEqual(open(os.path.join(self.d, "doh-v4.nft")).read(), before)
        self.assertIn("nft -c rejected", self.status()["last_errors"][0])

    def test_unbound_check_failure_rolls_back(self):
        self.make().update()
        before = open(self.cfg.doh_unbound_file).read()
        self.results["unbound-checkconf"] = bad("error")
        self.assertFalse(self.make(doms="other.example.net\n").update())
        self.assertEqual(open(self.cfg.doh_unbound_file).read(), before)
        self.assertNotIn(["restart"], self.calls[-2:])

    def test_shrunken_list_refused_unless_forced(self):
        big = "".join(f"5.5.{i // 250}.{i % 250 + 1}\n" for i in range(400))
        self.make(ips=big).update()
        self.assertFalse(self.make(ips="5.5.5.5\n").update())
        self.assertGreater(self.status()["ips"]["count"], 100)
        self.assertTrue(self.make(ips="5.5.5.5\n").update(force=True))
        self.assertLess(self.status()["ips"]["count"], 100)

    def test_guard_still_applies_to_downloaded_domains(self):
        self.cfg.doh_block_relay = True
        self.make(doms="icloud.com\ngithub.com\ndns.example.net\n").update()
        unb = open(self.cfg.doh_unbound_file).read()
        self.assertNotIn('"icloud.com."', unb)
        self.assertNotIn('"github.com."', unb)
        self.assertIn('"mask.icloud.com."', unb)

    def test_offline_keeps_previous_larger_list(self):
        big = "".join(f"5.5.{i // 250}.{i % 250 + 1}\n" for i in range(300))
        self.make(ips=big).update()
        n = self.status()["ips"]["count"]
        self.make(fail=("https://ips", "https://doms")).update()
        self.assertEqual(self.status()["ips"]["count"], n)
        self.assertIn('"use-application-dns.net."', open(self.cfg.doh_unbound_file).read())

    def test_first_run_offline_still_blocks_seeds(self):
        self.assertTrue(self.make(fail=("https://ips",)).update())
        self.assertIn("1.1.1.1", open(os.path.join(self.d, "doh-v4.nft")).read())

    def test_max_ips_enforced(self):
        self.cfg.doh_max_ips = 10
        self.assertFalse(self.make().update())
        self.assertFalse(os.path.exists(os.path.join(self.d, "doh-v4.nft")))


class TestPatcher(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        first = lambda paths: next((x for x in paths if os.path.exists(x)), None)
        pf = first([os.path.join(KIT, "patch_nft.py"), os.path.join(HERE, "..", "patch_nft.py")])
        is_dazfire = lambda path: "set dz_quarantine" in open(path).read()
        cls.hw = cls.render_hw()
        base = next((x for x in [os.path.join(KIT, "..", "phase1-protect", "etc", "nftables.conf"),
                                 os.path.join(KIT, "..", "dazfire-phase1", "etc", "nftables.conf"),
                                 cls.hw, "/etc/nftables.conf"]
                     if x and os.path.exists(x) and is_dazfire(x)), None)
        if not pf or not base:
            raise unittest.SkipTest("patch_nft.py or a ruleset to patch not found")
        spec = importlib.util.spec_from_file_location("patch_nft", pf)
        cls.p = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.p)
        cls.base = open(base).read()

    @staticmethod
    def render_hw():
        """The 0.7 hardware ruleset, rendered by phase1/render.py for a P340-like box."""
        r = next((x for x in [os.path.join(KIT, "..", "phase1", "render.py"),
                              os.path.join(KIT, "..", "hardware", "phase1", "render.py")] if os.path.exists(x)), None)
        if not r:
            return None
        import subprocess
        import tempfile
        d = tempfile.mkdtemp()
        sysfs = os.path.join(d, "sys")
        ports = {"WAN": "eno2", "AP_PORT": "enp2s0f2", "TRUSTED_PORT": "enp2s0f0",
                 "ISOLATED_PORT": "enp2s0f1", "MGMT": "enp2s0f3"}
        for n in ports.values():
            os.makedirs(os.path.join(sysfs, n, "device"))
            with open(os.path.join(sysfs, n, "type"), "w") as f:
                f.write("1\n")
        args = [x for k, v in ports.items() for x in (f"--{k}", v)]
        res = subprocess.run(["python3", "-B", r, "render", d, *args, "--WIFI", "none"],
                             env={**os.environ, "DZ_SYSFS": sysfs}, capture_output=True)
        return os.path.join(d, "nftables.conf") if res.returncode == 0 else None

    def test_idempotent_and_policy_switch(self):
        a = self.p.patch(self.base, "log")
        b = self.p.patch(a, "block")
        self.assertEqual(self.p.patch(b, "log"), a)
        self.assertEqual(a.count('include "/etc/dazfire/doh/doh-v4.nft"'), 1)
        self.assertEqual(a.count("set dz_doh_v4 {"), 1)
        always = ", ".join(z for z, d in (("$IOT", "define IOT"), ("$GUEST", "define GUEST"), ("$ISO", "define ISO"))
                           if d in self.base)
        self.assertIn("elements = { %s, $LAN }" % always, b)
        self.assertIn("elements = { $LAN }", a)

    def test_guest_and_isolated_always_blocked_when_defined(self):
        if not self.hw:
            self.skipTest("hardware-edition ruleset not found")
        hw = open(self.hw).read()
        log = self.p.patch(hw, "log")
        block = self.p.patch(log, "block")
        self.assertIn("elements = { $IOT, $GUEST, $ISO }", log)
        self.assertIn("elements = { $IOT, $GUEST, $ISO, $LAN }", block)
        self.assertNotIn("$GUEST", self.p.patch(self.base, "log").split("set dz_doh_watch_if")[0]
                         if "define GUEST" not in self.base else "")

    def test_ai_egress_rules(self):
        """0.13: the AI service's own traffic is pinned in the output chain; idempotent."""
        a = self.p.patch(self.base, "log", have_user=True)
        self.assertEqual(self.p.patch(a, "log", have_user=True), a)
        out = a[a.index("chain output"):]
        self.assertIn('meta skuid "dazfire-ai" ip daddr . tcp dport @dz_ai_local accept', out)
        self.assertIn('meta skuid "dazfire-ai" counter reject', out)
        self.assertEqual(a.count("set dz_ai_local {"), 1)
        # without the user (nft would refuse the name), no AI rules at all, and none left behind
        b = self.p.patch(a, "log", have_user=False)
        self.assertNotIn("dz_ai_", b)

    def test_rules_sit_before_established_accept(self):
        t = self.p.patch(self.base, "log")
        fwd = t[t.index("chain forward"):]
        self.assertLess(fwd.index("@dz_doh_block_if"), fwd.index("ct state established,related accept"))
        self.assertLess(fwd.index("@dz_noinet"), fwd.index("@dz_doh_block_if"))
        self.assertIn("reject with tcp reset", fwd)


if __name__ == "__main__":
    unittest.main()
