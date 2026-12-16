"""
Appliers: the code that actually touches nftables and Unbound.
Commands are argument lists (never a shell), and every element was validated
in rules.py before it gets here, so nothing user- or AI-supplied is parsed
as nft syntax.
"""
import ipaddress
import json
import os
import signal
import subprocess
import tempfile

SETS = ("dz_quarantine", "dz_noinet", "dz_untrusted", "dz_block_v4")


class ApplyError(Exception):
    pass


def _norm(set_name, elem):
    if set_name == "dz_block_v4":
        return ipaddress.ip_network(elem, strict=False).with_prefixlen
    return elem.lower()


class Nft:
    def __init__(self, family="inet", table="filter", binary=("nft",)):
        self.family, self.table = family, table
        self.cmd = [binary] if isinstance(binary, str) else list(binary)

    def _run(self, *args):
        r = subprocess.run([*self.cmd, *args], capture_output=True, text=True, timeout=20)
        if r.returncode != 0:
            raise ApplyError((r.stderr or r.stdout).strip()[:300])
        return r.stdout

    def list(self, set_name):
        data = json.loads(self._run("-j", "list", "set", self.family, self.table, set_name))
        out = set()
        for item in data.get("nftables", []):
            for e in (item.get("set") or {}).get("elem", []) or []:
                if isinstance(e, (str, int)):
                    out.add(_norm(set_name, str(e)))
                elif isinstance(e, dict) and "concat" in e:  # address . port (0.13)
                    out.add(_norm(set_name, " . ".join(str(x) for x in e["concat"])))
                elif isinstance(e, dict) and "prefix" in e:
                    out.add(_norm(set_name, f"{e['prefix']['addr']}/{e['prefix']['len']}"))
                elif isinstance(e, dict) and "elem" in e:  # element with metadata
                    v = e["elem"].get("val")
                    if isinstance(v, str):
                        out.add(_norm(set_name, v))
        return out

    def add(self, set_name, elem):
        self._run("add", "element", self.family, self.table, set_name, "{ " + elem + " }")

    def delete(self, set_name, elem):
        self._run("delete", "element", self.family, self.table, set_name, "{ " + elem + " }")

    def sync(self, set_name, desired):
        """Make the set contain exactly `desired`. Returns (added, removed)."""
        desired = {_norm(set_name, e) for e in desired}
        actual = self.list(set_name)
        added, removed = sorted(desired - actual), sorted(actual - desired)
        for e in removed:
            self.delete(set_name, e)
        for e in added:
            self.add(set_name, e)
        return added, removed


class SuricataThreshold:
    """Dazfire-managed Suricata threshold file (approved alert tuning).
    Suricata re-reads it when its rules reload (SIGUSR2): detection keeps running."""

    def __init__(self, path, pidfile="/run/suricata.pid"):
        self.path, self.pidfile = path, pidfile

    @staticmethod
    def render(tunes):
        """tunes: validated params dicts. Every value is an int, a fixed keyword or a
        validated IPv4 address, so nothing user-supplied becomes Suricata syntax."""
        lines = ["# Managed by dazfire-enforcer (approved alert tuning). Do not edit."]
        seen = set()
        for t in sorted(tunes, key=lambda x: (x["sid"], x["action"], (x.get("device") or {}).get("ip") or "")):
            sid = int(t["sid"])
            dev = t.get("device")
            if t["action"] == "suppress":
                if dev:
                    ip = str(ipaddress.IPv4Address(dev["ip"]))
                    line = f"suppress gen_id 1, sig_id {sid}, track by_either, ip {ip}"
                else:
                    line = f"suppress gen_id 1, sig_id {sid}"
            else:
                track = t["track"] if t.get("track") in ("by_src", "by_dst", "by_rule") else "by_src"
                line = f"threshold gen_id 1, sig_id {sid}, type limit, track {track}, count 1, seconds 3600"
                key = ("limit", sid)
                if key in seen:
                    continue
                seen.add(key)
            if line not in lines:
                lines.append(line)
        return "\n".join(lines) + "\n"

    def current(self):
        try:
            with open(self.path) as f:
                return f.read()
        except OSError:
            return None

    def sync(self, tunes):
        """Rewrite + tell Suricata to reload only if the tuning changed. Returns True if changed."""
        text = self.render(tunes)
        if text == self.current():
            return False
        d = os.path.dirname(self.path)
        fd, tmp = tempfile.mkstemp(prefix=".dazfire-threshold-", dir=d)
        with os.fdopen(fd, "w") as f:
            f.write(text)
        os.chmod(tmp, 0o644)
        os.replace(tmp, self.path)
        try:
            with open(self.pidfile) as f:
                pid = int(f.read().strip())
            os.kill(pid, signal.SIGUSR2)          # Suricata: reload rules and thresholds
        except (OSError, ValueError):
            pass                                  # not running: it reads the file when it starts
        return True


class UnboundRules:
    """Dazfire-managed Unbound include file of approved domain blocks."""

    def __init__(self, path, checkconf="unbound-checkconf", restart=("systemctl", "restart", "unbound")):
        self.path, self.checkconf, self.restart = path, checkconf, restart

    @staticmethod
    def render(domains):
        lines = ["# Managed by dazfire-enforcer (approved rules). Do not edit.", "server:"]
        lines += [f'    local-zone: "{d}." always_nxdomain' for d in sorted(domains)]
        return "\n".join(lines) + "\n"

    def current(self):
        try:
            with open(self.path) as f:
                return f.read()
        except OSError:
            return None

    def sync(self, domains):
        """Rewrite + reload only if the domain set changed. Returns True if changed."""
        text = self.render(domains)
        old = self.current()
        if text == old:
            return False
        d = os.path.dirname(self.path)
        fd, tmp = tempfile.mkstemp(prefix=".dazfire-rules-", dir=d)
        with os.fdopen(fd, "w") as f:
            f.write(text)
        os.chmod(tmp, 0o644)
        os.replace(tmp, self.path)
        r = subprocess.run([self.checkconf], capture_output=True, text=True, timeout=30)
        if r.returncode != 0:  # roll back to the last good file
            if old is None:
                os.remove(self.path)
            else:
                with open(self.path, "w") as f:
                    f.write(old)
            raise ApplyError("unbound-checkconf rejected the rules: " + (r.stderr or r.stdout)[:200])
        r = subprocess.run(list(self.restart), capture_output=True, text=True, timeout=60)
        if r.returncode != 0:
            raise ApplyError("could not restart unbound: " + (r.stderr or r.stdout)[:200])
        return True
