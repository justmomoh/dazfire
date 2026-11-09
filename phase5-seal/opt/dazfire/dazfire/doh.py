"""Encrypted-DNS bypass protection (Phase 5).

Devices can skip Dazfire's filtered resolver by sending DNS inside HTTPS (DoH,
TCP/UDP 443) or TLS/QUIC (DoT/DoQ, port 853). Dazfire closes that in three
layers:

1. DNS:  NXDOMAIN for known DoH hostnames, and for Firefox's canary domain
         (use-application-dns.net), which tells Firefox to turn default DoH off.
2. IP:   reject TCP/UDP 443 and 853 to known DoH resolver IPs (nftables set
         dz_doh_v4), for devices that have a resolver IP hardcoded.
3. Port: reject port 853 (DoT/DoQ) to anywhere.

Security notes (portfolio talking points):
- Both lists are UNTRUSTED INPUT that ends up inside root-loaded config
  (nftables and Unbound). Every entry is parsed strictly, re-rendered from
  parsed values (never copied through), and the result is validated with
  `nft -c` / `unbound-checkconf` before it goes live, with rollback.
- A bad list must not break the internet. Dazfire refuses to block shared CDN
  ranges (one public DoH list includes 234 shared Cloudflare addresses), wide
  ranges, non-public addresses, the IPs Dazfire itself depends on, and parent
  domains of anything protected. An update that shrinks the list sharply is
  treated as a broken or poisoned download and refused.
- The include file loaded by nftables lives in root-only /etc/dazfire/doh,
  never in a directory a service account can write.
"""
import collections
import ipaddress
import json
import os
import re
import socket
import subprocess
import tempfile
import time
import urllib.request

UA = "dazfire-doh/0.5"
MAX_DOWNLOAD_BYTES = 10 * 1024 * 1024
MAX_PREFIX = 24          # never block anything wider than a /24 from a list
CHUNK = 256              # addresses per nft statement

CANARY_DOMAINS = ("use-application-dns.net",)
ICLOUD_RELAY_DOMAINS = ("mask.icloud.com", "mask-h2.icloud.com")

# Always blocked even if no list downloads: the big public resolvers.
SEED_IPS = (
    "1.1.1.1", "1.0.0.1", "1.1.1.2", "1.0.0.2", "1.1.1.3", "1.0.0.3",            # Cloudflare
    "8.8.8.8", "8.8.4.4",                                                        # Google
    "9.9.9.9", "149.112.112.112", "9.9.9.10", "149.112.112.10",                   # Quad9
    "9.9.9.11", "149.112.112.11",
    "208.67.222.222", "208.67.220.220", "208.67.222.123", "208.67.220.123",      # OpenDNS
    "94.140.14.14", "94.140.15.15", "94.140.14.15", "94.140.15.16",              # AdGuard
    "185.228.168.9", "185.228.169.9", "185.228.168.168", "185.228.169.168",      # CleanBrowsing
)
SEED_DOMAINS = (
    "dns.google", "dns.google.com", "cloudflare-dns.com", "one.one.one.one",
    "dns.quad9.net", "doh.opendns.com", "dns.adguard-dns.com", "dns.nextdns.io",
    "doh.cleanbrowsing.org", "doh.dns.sb", "dns.mullvad.net", "doh.mullvad.net",
)

# Shared CDN ranges: a DoH service on one of these shares the IP with many
# ordinary websites, so an IP block would break unrelated sites. Those DoH
# services are still stopped by the DNS layer.
CDN_GUARD = tuple(ipaddress.ip_network(n) for n in (
    # Cloudflare (published ranges)
    "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
    "141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20",
    "197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
    "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
    # Fastly (also serves raw.githubusercontent.com, which Dazfire updates from)
    "23.235.32.0/20", "43.249.72.0/22", "103.244.50.0/24", "103.245.222.0/23",
    "103.245.224.0/24", "104.156.80.0/20", "140.248.64.0/18", "140.248.128.0/17",
    "146.75.0.0/17", "151.101.0.0/16", "157.52.64.0/18", "167.82.0.0/17",
    "172.111.64.0/18", "185.31.16.0/22", "199.27.72.0/21", "199.232.0.0/16",
    "185.199.108.0/22",
))

# Hosts whose current IPs must never land in the set (resolved at update time)
PROTECTED_HOSTS = ("api.anthropic.com", "deb.debian.org", "security.debian.org",
                   "raw.githubusercontent.com", "rules.emergingthreats.net", "pool.ntp.org")

# Domains Dazfire depends on: never block them, their parents, or their subdomains.
DEPENDS_ON_DOMAINS = (
    "dazfire.home", "localhost", "local", "arpa",
    "anthropic.com", "debian.org", "githubusercontent.com", "github.com", "ntp.org",
    "emergingthreats.net",
)
# Major sites: never block the domain itself or a parent of it (an entry "com" or
# "google.com" would take out much of the web), but their DoH subdomains such as
# dns.google.com or doh.dns.apple.com are fair game.
MAJOR_DOMAINS = (
    "google.com", "apple.com", "icloud.com", "microsoft.com", "windowsupdate.com",
    "amazon.com", "cloudflare.com", "akamai.net", "fastly.net",
)
# Private Relay names follow the block_icloud_private_relay setting, even if a list has them
RELAY_ALL = ICLOUD_RELAY_DOMAINS + ("mask-canary.icloud.com",)

HOSTNAME_RE = re.compile(r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}$")
IP_TOKEN_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}(?:/\d{1,2})?$")
SAFE_NFT_RE = re.compile(r"^[0-9./]+$")


# ------------------------------------------------------------------ parsing
def parse_ip_list(text):
    """One IPv4 address or CIDR per line; '#' comments allowed. Anything else is rejected."""
    nets, rejected = set(), 0
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        if not IP_TOKEN_RE.match(line):
            rejected += 1
            continue
        try:
            nets.add(ipaddress.IPv4Network(line, strict=False))
        except ValueError:
            rejected += 1
    return nets, rejected


def parse_domain_list(text):
    """Accepts plain, '*.domain', '||domain^' and hosts ('0.0.0.0 domain') formats."""
    domains, rejected = set(), 0
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].split("!", 1)[0].strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) == 2 and parts[0] in ("0.0.0.0", "127.0.0.1"):
            parts = parts[1:]
        if len(parts) != 1:
            rejected += 1
            continue
        d = parts[0].lower()
        if d.startswith("||") and d.endswith("^"):
            d = d[2:-1]
        if d.startswith("*."):
            d = d[2:]
        d = d.rstrip(".")
        if not HOSTNAME_RE.match(d):
            rejected += 1
            continue
        domains.add(d)
    return domains, rejected


# ------------------------------------------------------------------ guards
def filter_ips(nets, protected_ips=(), guard=CDN_GUARD):
    """Drop anything unsafe to block. Returns (collapsed list, Counter of drop reasons)."""
    dropped = collections.Counter()
    prot = [ipaddress.ip_address(p) for p in protected_ips]
    kept = []
    for n in nets:
        if n.prefixlen < MAX_PREFIX:
            dropped["wider than /24"] += 1
        elif not (n.network_address.is_global and n.broadcast_address.is_global):
            dropped["not a public address"] += 1
        elif any(n.overlaps(g) for g in guard):
            dropped["shared CDN range"] += 1
        elif any(p in n for p in prot):
            dropped["Dazfire depends on it"] += 1
        else:
            kept.append(n)
    return sorted(ipaddress.collapse_addresses(kept)), dropped


def filter_domains(domains, depends_on=DEPENDS_ON_DOMAINS, major=MAJOR_DOMAINS):
    dropped, kept = 0, set()
    for d in domains:
        if (d in RELAY_ALL
                or any(d == p or d.endswith("." + p) or p.endswith("." + d) for p in depends_on)
                or any(d == p or p.endswith("." + d) for p in major)):
            dropped += 1
        else:
            kept.add(d)
    return kept, dropped


def check_shrink(new_count, prev_count, ratio):
    """None if fine, else a reason. A sudden collapse usually means a broken download."""
    if prev_count and new_count < prev_count * ratio:
        return (f"new list has {new_count} addresses, under {ratio:.0%} of the last good "
                f"list ({prev_count}); keeping the old one (use --force to override)")
    return None


# ------------------------------------------------------------------ rendering
def render_nft(nets):
    out = ["# Managed by dazfire-doh-update. Do not edit; loaded by /etc/nftables.conf.\n"]
    items = [str(n) if n.prefixlen < 32 else str(n.network_address) for n in nets]
    for s in items:  # defense in depth: rendered values can only be digits, dots, slash
        if not SAFE_NFT_RE.match(s):
            raise ValueError(f"refusing to render unsafe value {s!r}")
    for i in range(0, len(items), CHUNK):
        out.append("add element inet filter dz_doh_v4 { " + ", ".join(items[i:i + CHUNK]) + " }\n")
    return "".join(out)


def render_nft_live(nets):
    """Atomic live update: one nft transaction flushes and refills the set."""
    body = render_nft(nets).split("\n", 1)[1]
    return "flush set inet filter dz_doh_v4\n" + body


def render_unbound(domains):
    lines = ["# Managed by dazfire-doh-update. Do not edit.\n", "server:\n"]
    for d in sorted(domains):
        if not HOSTNAME_RE.match(d):
            raise ValueError(f"refusing to render unsafe domain {d!r}")
        lines.append(f'    local-zone: "{d}." always_nxdomain\n')
    return "".join(lines)


# ------------------------------------------------------------------ updater
def fetch(url):
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    with urllib.request.urlopen(req, timeout=60) as r:
        data = r.read(MAX_DOWNLOAD_BYTES + 1)
    if len(data) > MAX_DOWNLOAD_BYTES:
        raise ValueError(f"download exceeds {MAX_DOWNLOAD_BYTES} bytes")
    return data.decode("utf-8", "replace")


def resolve_v4(hosts):
    ips = set()
    for h in hosts:
        try:
            for info in socket.getaddrinfo(h, 443, socket.AF_INET, socket.SOCK_STREAM):
                ips.add(info[4][0])
        except OSError:
            pass
    return ips


def _write_atomic(path, text, mode=0o644):
    d = os.path.dirname(path)
    fd, tmp = tempfile.mkstemp(dir=d, prefix=".tmp-")
    with os.fdopen(fd, "w") as f:
        f.write(text)
    os.chmod(tmp, mode)
    os.replace(tmp, path)


class UpdateError(Exception):
    pass


class Updater:
    def __init__(self, cfg, fetch=fetch, resolve=resolve_v4, run=None,
                 nft=("nft",), nftables_conf="/etc/nftables.conf",
                 checkconf=("unbound-checkconf",), restart_unbound=("systemctl", "restart", "unbound")):
        self.cfg, self.fetch, self.resolve = cfg, fetch, resolve
        self.run = run or (lambda cmd, **kw: subprocess.run(cmd, capture_output=True, text=True, **kw))
        self.nft, self.nftables_conf = list(nft), nftables_conf
        self.checkconf, self.restart_unbound = list(checkconf), list(restart_unbound)
        self.nft_file = os.path.join(cfg.doh_state_dir, "doh-v4.nft")
        self.status_file = os.path.join(cfg.doh_state_dir, "status.json")
        self.log = []

    def say(self, msg):
        self.log.append(msg)
        print(msg)

    def status(self):
        try:
            with open(self.status_file) as f:
                return json.load(f)
        except (OSError, ValueError):
            return {}

    def _collect(self, urls, parser, label):
        items, ok = set(), 0
        for url in urls:
            try:
                got, rejected = parser(self.fetch(url))
            except Exception as e:  # keep going with the other sources
                self.say(f"  WARN {label} source failed: {url}: {e}")
                continue
            ok += 1
            self.say(f"  {label}: {url}: {len(got)} accepted, {rejected} lines rejected")
            items |= got
        return items, ok

    # -- IP layer
    def update_ips(self, force=False):
        cfg, prev = self.cfg, self.status().get("ips", {})
        nets, ok = self._collect(cfg.doh_ip_sources, parse_ip_list, "IPs")
        nets |= {ipaddress.IPv4Network(s) for s in SEED_IPS}
        protected = self.resolve(PROTECTED_HOSTS)
        kept, dropped = filter_ips(nets, protected)
        count = sum(n.num_addresses for n in kept)  # addresses, not merged ranges
        for why, n in sorted(dropped.items()):
            self.say(f"  IPs: dropped {n} ({why})")
        if not ok:
            self.say("  WARN no IP source downloaded; using built-in resolver list only")
        if count > cfg.doh_max_ips:
            raise UpdateError(f"{count} addresses exceeds max_ips={cfg.doh_max_ips}")
        if ok and not force:
            reason = check_shrink(count, prev.get("count", 0), cfg.doh_min_keep_ratio)
            if reason:
                raise UpdateError(reason)
        if not ok and prev.get("count", 0) > count and os.path.exists(self.nft_file):
            self.say("  keeping the previous (larger) address list")
            return prev

        old = open(self.nft_file).read() if os.path.exists(self.nft_file) else None
        _write_atomic(self.nft_file, render_nft(kept))
        r = self.run(self.nft + ["-c", "-f", self.nftables_conf])
        if r.returncode != 0:
            self._restore(self.nft_file, old)
            raise UpdateError("nft -c rejected the ruleset with the new list: " + (r.stderr or "")[:300])
        live = os.path.join(cfg.doh_state_dir, ".live.nft")
        _write_atomic(live, render_nft_live(kept), 0o600)
        r = self.run(self.nft + ["-f", live])
        os.remove(live)
        if r.returncode != 0:
            raise UpdateError("live update failed (is the Phase 5 ruleset loaded?): " + (r.stderr or "")[:300])
        self.say(f"  IPs: {count} addresses active in dz_doh_v4 ({len(kept)} set entries)")
        return {"count": count, "sources_ok": ok, "dropped": dict(dropped), "updated": time.time()}

    # -- DNS layer
    def update_domains(self):
        cfg = self.cfg
        doms, ok = self._collect(cfg.doh_domain_sources, parse_domain_list, "domains")
        # the guard applies to downloaded entries; built-in entries are curated
        # (mask.icloud.com would otherwise be dropped as a child of icloud.com)
        doms, dropped = filter_domains(doms)
        doms |= set(SEED_DOMAINS) | set(CANARY_DOMAINS)
        if cfg.doh_block_relay:
            doms |= set(ICLOUD_RELAY_DOMAINS)
        if dropped:
            self.say(f"  domains: dropped {dropped} (protected or parent of protected)")
        if len(doms) > cfg.doh_max_domains:
            raise UpdateError(f"{len(doms)} domains exceeds max_domains={cfg.doh_max_domains}")
        path = cfg.doh_unbound_file
        old = open(path).read() if os.path.exists(path) else None
        _write_atomic(path, render_unbound(doms))
        r = self.run(self.checkconf)
        if r.returncode != 0:
            self._restore(path, old)
            raise UpdateError("unbound-checkconf rejected the DoH domains: " + (r.stderr or r.stdout or "")[:300])
        r = self.run(self.restart_unbound)
        if r.returncode != 0:
            raise UpdateError("could not restart unbound: " + (r.stderr or "")[:200])
        self.say(f"  domains: {len(doms)} blocked (canary use-application-dns.net included)")
        return {"count": len(doms), "sources_ok": ok, "updated": time.time()}

    @staticmethod
    def _restore(path, old):
        if old is None:
            os.remove(path)
        else:
            _write_atomic(path, old)

    def update(self, force=False):
        st, errors = self.status(), []
        for key, fn in (("ips", lambda: self.update_ips(force)), ("domains", self.update_domains)):
            try:
                st[key] = fn()
            except (UpdateError, OSError) as e:
                errors.append(f"{key}: {e}")
                self.say(f"  ERROR {key}: {e}")
        st["lan_policy"] = self.cfg.doh_lan_policy
        st["last_run"] = time.time()
        st["last_errors"] = errors
        _write_atomic(self.status_file, json.dumps(st, indent=1, sort_keys=True))
        return not errors
