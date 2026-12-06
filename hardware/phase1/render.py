#!/usr/bin/env python3
"""
Dazfire Phase 1 renderer: one network layout for any access point.

  render.py plan   [--conf ports.conf] [--ROLE name ...]   print the port plan (KEY=value lines)
  render.py render OUTDIR [--conf ...] [--ROLE name ...]   write interfaces, nftables.conf,
                                                            kea-dhcp4.conf, unbound-dazfire.conf

Layout:
  WAN            DHCP from the modem / ISP router
  AP_PORT        untagged           -> br-trusted   10.10.10.0/24  (with TRUSTED_PORT)
                 (+ VLAN_TRUSTED if set: only for an AP that tags its main network)
                 VLAN 30            -> br-untrusted 10.10.30.0/24
                 VLAN 40            -> AP_PORT.40   10.10.40.0/24  Guest, internet only
  ISOLATED_PORT  10.10.50.0/24, internet only, nothing internal in either direction
  MGMT           10.10.99.0/24, SSH to Dazfire only

A plain Wi-Fi router in AP mode sends everything untagged: all devices land on
Trusted, and Dazfire's Untrusted *group* (by MAC, Phase 5) does the sorting.
A VLAN access point adds real separation with no change on Dazfire.
Environment: DZ_SYSFS overrides /sys/class/net (tests).
"""
import json
import os
import re
import subprocess
import sys

SYS = os.environ.get("DZ_SYSFS", "/sys/class/net")
ROLES_OPTIONAL = ("MGMT", "ISOLATED_PORT", "TRUSTED_PORT")   # auto-fill order after AP_PORT
NAME_RE = re.compile(r"^[a-zA-Z0-9_-]{1,13}$")                 # leaves room for ".40"


class PlanError(Exception):
    pass


def read_conf(path):
    conf = {}
    with open(path) as f:
        for line in f:
            m = re.match(r"^\s*([A-Z_]+)=(\S*)", line)
            if m:
                conf[m.group(1)] = m.group(2)
    return conf


def _cat(path):
    try:
        with open(path) as f:
            return f.read().strip()
    except OSError:
        return ""


def wired_ports():
    out = []
    for n in sorted(os.listdir(SYS)):
        p = os.path.join(SYS, n)
        if not os.path.exists(os.path.join(p, "device")):
            continue
        if os.path.isdir(os.path.join(p, "wireless")) or os.path.exists(os.path.join(p, "phy80211")):
            continue
        if _cat(os.path.join(p, "type")) != "1":
            continue
        out.append(n)
    return out


def wifi_ports():
    return sorted(n for n in os.listdir(SYS)
                  if os.path.isdir(os.path.join(SYS, n, "wireless")) or os.path.exists(os.path.join(SYS, n, "phy80211")))


def has_link(n):
    return _cat(os.path.join(SYS, n, "carrier")) == "1"


def default_route_dev():
    try:
        out = subprocess.run(["ip", "-4", "route", "show", "default"], capture_output=True, text=True).stdout
    except OSError:
        return ""
    m = re.search(r"\bdev (\S+)", out)
    return m.group(1) if m else ""


def plan(conf, overrides=None):
    """Decide which port does what. Returns a dict of role -> port ('' = not used)."""
    conf = dict(conf)
    conf.update({k: v for k, v in (overrides or {}).items() if v is not None})
    wired = wired_ports()
    roles = {}
    # WAN
    wan = conf.get("WAN", "auto")
    if wan in ("", "auto"):
        dev = default_route_dev()
        if dev in wired:
            wan = dev
        else:
            linked = [w for w in wired if has_link(w)]
            if len(linked) != 1:
                raise PlanError("can't tell which port is the internet port (cabled ports: "
                                f"{', '.join(linked) or 'none'}). Plug ONLY that port into your router, "
                                "or set WAN=<port> in ports.conf (or --WAN <port>)")
            wan = linked[0]
    elif wan not in wired:
        raise PlanError(f"WAN port '{wan}' not found (wired ports: {', '.join(wired) or 'none'})")
    roles["WAN"] = wan
    used = {wan}
    # named roles that exist on this machine
    wanted = ("AP_PORT",) + ROLES_OPTIONAL
    pending = []
    for r in wanted:
        v = conf.get(r, "")
        if v == "none":
            roles[r] = ""
        elif v in wired and v not in used:
            roles[r] = v
            used.add(v)
        else:
            pending.append(r)
    # fill the rest from leftover ports, in priority order
    spare = [w for w in wired if w not in used]
    for r in wanted:
        if r in pending:
            roles[r] = spare.pop(0) if spare else ""
            if roles[r]:
                used.add(roles[r])
    if not roles["AP_PORT"]:
        raise PlanError("need at least 2 wired ports: one for the internet, one for your Wi-Fi access point")
    for r, v in roles.items():
        if v and not NAME_RE.match(v):
            raise PlanError(f"interface name '{v}' ({r}) is too long or has odd characters")
    vl = {}
    for k, d in (("VLAN_TRUSTED", "none"), ("VLAN_UNTRUSTED", "30"), ("VLAN_GUEST", "40")):
        v = conf.get(k, d)
        if k == "VLAN_TRUSTED" and v == "none":
            vl[k] = v
            continue
        if not v.isdigit() or not 2 <= int(v) <= 4094:
            raise PlanError(f"bad VLAN id {k}={v}")
        vl[k] = v
    nums = [v for v in vl.values() if v != "none"]
    if len(set(nums)) != len(nums):
        raise PlanError("the VLAN ids must differ")
    roles.update(vl)
    wifi = conf.get("WIFI", "auto")
    roles["WIFI"] = "" if wifi == "none" else " ".join(wifi_ports()) if wifi in ("", "auto") else wifi
    for w in roles["WIFI"].split():
        if not re.match(r"^[a-zA-Z0-9._-]{1,15}$", w):
            raise PlanError(f"bad Wi-Fi interface name '{w}'")
    return roles


# ----------------------------------------------------------------------------- files
def interfaces(r):
    ap, t, u, g = r["AP_PORT"], r["VLAN_TRUSTED"], r["VLAN_UNTRUSTED"], r["VLAN_GUEST"]
    tagged = t != "none"
    trusted_ports = " ".join(p for p in (ap, f"{ap}.{t}" if tagged else "", r["TRUSTED_PORT"]) if p)
    tdesc = f"untagged + VLAN {t}" if tagged else "untagged"
    # Only for an AP that tags its main network. With both untagged and a tagged
    # Trusted VLAN on one cable, Dazfire's bridge copies every broadcast it hears
    # untagged back out tagged; an AP that bridges both (or ignores the tag) then
    # learns its own clients on the cable and stops delivering to them (found with
    # an ASUS ExpertWiFi EBR63). Hence the default: untagged only.
    trusted_vlan = (f"\nauto {ap}.{t}\niface {ap}.{t} inet manual\n    vlan-raw-device {ap}\n" if tagged else "")
    s = f"""# Dazfire: /etc/network/interfaces (generated by phase1/install.sh from ports.conf)
#   WAN        {r['WAN']}  -> modem / ISP router
#   Trusted    br-trusted   10.10.10.0/24 = {ap} {tdesc}{(' + ' + r['TRUSTED_PORT']) if r['TRUSTED_PORT'] else ''}
#   Untrusted  br-untrusted 10.10.30.0/24 = {ap} VLAN {u}
#   Guest      {ap}.{g}  10.10.40.0/24, internet only
#   Isolated   {r['ISOLATED_PORT'] or '(none)'}  10.10.50.0/24, internet only
#   Mgmt       {r['MGMT'] or '(none)'}  10.10.99.0/24, SSH only

source /etc/network/interfaces.d/*

auto lo
iface lo inet loopback

# WAN: modem / ISP router
allow-hotplug {r['WAN']}
iface {r['WAN']} inet dhcp

# Access point port. Untagged traffic is Trusted (any router in AP mode works);
# a VLAN access point adds Untrusted ({u}) and Guest ({g}) on the same cable.
auto {ap}
iface {ap} inet manual
{trusted_vlan}
auto {ap}.{u}
iface {ap}.{u} inet manual
    vlan-raw-device {ap}

auto {ap}.{g}
iface {ap}.{g} inet static
    address 10.10.40.1/24
    vlan-raw-device {ap}
"""
    if r["TRUSTED_PORT"]:
        s += f"""
# Wired Trusted port (untagged only)
auto {r['TRUSTED_PORT']}
iface {r['TRUSTED_PORT']} inet manual
"""
    s += f"""
# Trusted: AP {tdesc}{' + wired port' if r['TRUSTED_PORT'] else ''}
auto br-trusted
iface br-trusted inet static
    address 10.10.10.1/24
    bridge_ports {trusted_ports}
    bridge_stp off
    bridge_fd 0
    bridge_waitport 0

# Untrusted: Wi-Fi "Things" (VLAN {u}), plus any AP LAN ports set to VLAN {u}
auto br-untrusted
iface br-untrusted inet static
    address 10.10.30.1/24
    bridge_ports {ap}.{u}
    bridge_stp off
    bridge_fd 0
    bridge_waitport 0
"""
    if r["ISOLATED_PORT"]:
        s += f"""
# Isolated: internet only (add a switch for more devices)
auto {r['ISOLATED_PORT']}
iface {r['ISOLATED_PORT']} inet static
    address 10.10.50.1/24
"""
    if r["MGMT"]:
        s += f"""
# Management: plug a laptop in here if you ever lock yourself out
auto {r['MGMT']}
iface {r['MGMT']} inet static
    address 10.10.99.1/24
"""
    return s


def nftables(r):
    iso, mgmt = r["ISOLATED_PORT"], r["MGMT"]
    guest = f"{r['AP_PORT']}.{r['VLAN_GUEST']}"
    zones = "$LAN, $IOT, $GUEST" + (", $ISO" if iso else "")
    d = [f'define WAN     = "{r["WAN"]}"', 'define LAN     = "br-trusted"', 'define IOT     = "br-untrusted"',
         f'define GUEST   = "{guest}"']
    if iso:
        d.append(f'define ISO     = "{iso}"')
    if mgmt:
        d.append(f'define MGMT    = "{mgmt}"')
    d += ["define LAN_NET = 10.10.10.0/24", "define IOT_NET = 10.10.30.0/24", "define GUEST_NET = 10.10.40.0/24"]
    if iso:
        d.append("define ISO_NET = 10.10.50.0/24")
    d += ["define ROUTER_LAN = 10.10.10.1", "define ROUTER_IOT = 10.10.30.1", "define ROUTER_GUEST = 10.10.40.1"]
    if iso:
        d.append("define ROUTER_ISO = 10.10.50.1")
    mgmt_in = f"""
        # Management port: DHCP for a rescue laptop, and SSH
        iifname $MGMT udp dport 67 accept
        iifname $MGMT tcp dport 22 accept
""" if mgmt else ""
    iso_fwd = """
        # Isolated -> internet only. Nothing internal, in either direction.
        iifname $ISO oifname $WAN accept
""" if iso else ""
    nat = ""
    for z, ip in (("LAN", "ROUTER_LAN"), ("IOT", "ROUTER_IOT"), ("GUEST", "ROUTER_GUEST")) + ((("ISO", "ROUTER_ISO"),) if iso else ()):
        nat += f"        iifname ${z} udp dport 53 ip daddr != ${ip} dnat to ${ip}\n"
        nat += f"        iifname ${z} tcp dport 53 ip daddr != ${ip} dnat to ${ip}\n"
    return f"""#!/usr/sbin/nft -f
# Dazfire: /etc/nftables.conf (generated by phase1/install.sh from ports.conf)
# Default-deny firewall. Zones:
#   Trusted (LAN)    10.10.10.0/24  AP {('untagged + VLAN ' + r['VLAN_TRUSTED']) if r['VLAN_TRUSTED'] != 'none' else 'untagged only'}{' + wired port' if r['TRUSTED_PORT'] else ''}
#   Untrusted (IOT)  10.10.30.0/24  AP VLAN {r['VLAN_UNTRUSTED']}; can never start connections to Trusted
#   Guest            10.10.40.0/24  AP VLAN {r['VLAN_GUEST']}; internet only
#   Isolated (ISO)   10.10.50.0/24  {iso or '(not used)'}; internet only
#   Mgmt             10.10.99.0/24  {mgmt or '(not used)'}; SSH to Dazfire only
# Devices on Trusted can also be moved to the Untrusted GROUP by MAC (Phase 5).
# Validate before loading:  nft -c -f /etc/nftables.conf

flush ruleset

{chr(10).join(d)}

table inet filter {{

    # Filled by the Dazfire core in later phases (threat intel, AI-approved blocks)
    set dz_block_v4 {{
        type ipv4_addr
        flags interval
        comment "Dazfire dynamic blocklist"
    }}

    # Devices quarantined by Dazfire (MAC-based), e.g. new or suspicious devices
    set dz_quarantine {{
        type ether_addr
        comment "Dazfire quarantined devices"
    }}

    chain input {{
        type filter hook input priority filter; policy drop;

        ct state established,related accept
        ct state invalid drop
        iif "lo" accept

        # Limited ICMP for diagnostics
        ip protocol icmp icmp type {{ echo-request, destination-unreachable, time-exceeded }} limit rate 10/second accept
        meta l4proto ipv6-icmp accept

        # DHCP + DNS from the client zones
        iifname {{ {zones} }} udp dport {{ 53, 67 }} accept
        iifname {{ {zones} }} tcp dport 53 accept
{mgmt_in}
        # SSH: Trusted zone{' and management port' if mgmt else ''} only (never Untrusted, Guest, Isolated or WAN)
        iifname $LAN tcp dport 22 accept

        # Dashboard (port 8080, bound to 10.10.10.1): Trusted zone only
        iifname $LAN ip daddr $ROUTER_LAN tcp dport 8080 accept

        # Broadcast/multicast chatter (NetBIOS, mDNS, SSDP) is dropped quietly
        meta pkttype {{ broadcast, multicast }} drop

        log prefix "dz-in-drop " level info limit rate 10/minute
        counter drop
    }}

    chain forward {{
        type filter hook forward priority filter; policy drop;

        ct state established,related accept
        ct state invalid drop

        # Dynamic blocks and quarantine come first
        ip daddr @dz_block_v4 log prefix "dz-block " level info limit rate 10/minute counter drop
        ether saddr @dz_quarantine log prefix "dz-quar " level info limit rate 10/minute counter drop

        # Same zone (wired <-> Wi-Fi). Normally bridged without touching this
        # chain; needed if br_netfilter is loaded (Docker and others load it).
        iifname $LAN oifname $LAN accept
        iifname $IOT oifname $IOT accept

        # Trusted -> internet, Trusted -> Untrusted (casting, controlling devices)
        iifname $LAN oifname $WAN accept
        iifname $LAN oifname $IOT accept

        # Untrusted -> internet only. Untrusted can never initiate to Trusted.
        iifname $IOT oifname $WAN accept

        # Guest -> internet only. Nothing internal, in either direction.
        iifname $GUEST oifname $WAN accept
{iso_fwd}
        # Management forwards nothing: it is a door into the firewall, not a network.

        log prefix "dz-fwd-drop " level info limit rate 10/minute
        counter drop
    }}

    chain output {{
        type filter hook output priority filter; policy accept;
    }}
}}

table ip nat {{
    chain prerouting {{
        type nat hook prerouting priority dstnat; policy accept;

        # Force all plain DNS to Dazfire's resolver, so devices with hardcoded
        # DNS (8.8.8.8 etc.) still get filtered and logged. (DoH bypass = Phase 2+)
{nat}    }}

    chain postrouting {{
        type nat hook postrouting priority srcnat; policy accept;
        oifname $WAN masquerade
    }}
}}
"""


def kea(r):
    guest = f"{r['AP_PORT']}.{r['VLAN_GUEST']}"
    ifs = ["br-trusted", "br-untrusted", guest] + [x for x in (r["ISOLATED_PORT"], r["MGMT"]) if x]

    def sub(sid, net, iface, pool, extra_opts=True, domain=None, short=False):
        o = {"id": sid, "subnet": f"{net}.0/24", "interface": iface,
             "pools": [{"pool": f"{net}.{pool[0]} - {net}.{pool[1]}"}]}
        if short:
            o.update({"valid-lifetime": 3600, "renew-timer": 900, "rebind-timer": 1800})
        if extra_opts:
            opts = [{"name": "routers", "data": f"{net}.1"}, {"name": "domain-name-servers", "data": f"{net}.1"}]
            if domain:
                opts.append({"name": "domain-name", "data": domain})
            o["option-data"] = opts
        return o

    subnets = [sub(10, "10.10.10", "br-trusted", (100, 250), domain="lan.dazfire.home"),
               sub(30, "10.10.30", "br-untrusted", (100, 199), domain="iot.dazfire.home"),
               sub(40, "10.10.40", guest, (100, 199), short=True)]
    if r["ISOLATED_PORT"]:
        subnets.append(sub(50, "10.10.50", r["ISOLATED_PORT"], (100, 199), domain="iso.dazfire.home"))
    if r["MGMT"]:
        subnets.append(sub(99, "10.10.99", r["MGMT"], (100, 110), extra_opts=False))   # no gateway, no DNS
    cfg = {"Dhcp4": {
        "interfaces-config": {"interfaces": ifs},
        "lease-database": {"type": "memfile", "persist": True, "name": "/var/lib/kea/kea-leases4.csv",
                           "lfc-interval": 3600},
        "valid-lifetime": 7200, "renew-timer": 1800, "rebind-timer": 3600,
        "subnet4": subnets,
        "loggers": [{"name": "kea-dhcp4", "output_options": [{"output": "syslog"}], "severity": "INFO"}]}}
    return ("// Dazfire: /etc/kea/kea-dhcp4.conf (generated by phase1/install.sh from ports.conf)\n"
            "// Client hostnames in the lease file are ATTACKER-CONTROLLED text; Dazfire treats them\n"
            "// as untrusted before they reach the AI. 10.10.10.2-99 are free for fixed addresses\n"
            "// (10.10.10.2 = the access point). Validate:  sudo -u _kea kea-dhcp4 -t /etc/kea/kea-dhcp4.conf\n"
            + json.dumps(cfg, indent=2) + "\n")


def unbound(r):
    nets = ["10.10.10", "10.10.30", "10.10.40"] + (["10.10.50"] if r["ISOLATED_PORT"] else [])
    ifs = "\n".join(f"    interface: {n}.1" for n in nets)
    acl = "\n".join(f"    access-control: {n}.0/24 allow" for n in nets)
    return f"""# Dazfire: /etc/unbound/unbound.conf.d/dazfire.conf (generated by phase1/install.sh)
# Local recursive, validating resolver for every client zone.
# Validate:  unbound-checkconf

server:
    interface: 127.0.0.1
{ifs}
    port: 53

    access-control: 0.0.0.0/0 refuse
    access-control: 127.0.0.0/8 allow
{acl}

    do-ip4: yes
    do-ip6: no
    do-udp: yes
    do-tcp: yes

    # Privacy / hardening
    hide-identity: yes
    hide-version: yes
    qname-minimisation: yes
    harden-glue: yes
    harden-dnssec-stripped: yes
    harden-below-nxdomain: yes
    aggressive-nsec: yes
    deny-any: yes
    private-address: 10.0.0.0/8
    private-address: 172.16.0.0/12
    private-address: 192.168.0.0/16

    # Performance
    prefetch: yes
    num-threads: 2
    msg-cache-size: 64m
    rrset-cache-size: 128m

    # Visibility (feeds Dazfire in Phase 2). Logs go to the journal.
    use-syslog: yes
    log-queries: yes
    log-local-actions: yes
    verbosity: 1

    # Local names
    local-zone: "dazfire.home." static
    local-data: "dazfire.home. IN A 10.10.10.1"
    local-data: "fw.dazfire.home. IN A 10.10.10.1"
    local-data: "ap.dazfire.home. IN A 10.10.10.2"
"""


def main(argv):
    if len(argv) < 2 or argv[1] not in ("plan", "render"):
        print(__doc__)
        return 2
    cmd, args = argv[1], argv[2:]
    here = os.path.dirname(os.path.abspath(__file__))
    conf_path, out, over = os.path.join(here, "ports.conf"), None, {}
    i = 0
    while i < len(args):
        a = args[i]
        if a == "--conf":
            conf_path = args[i + 1]; i += 2
        elif a.startswith("--") and a[2:] in ("WAN", "AP_PORT", "TRUSTED_PORT", "ISOLATED_PORT", "MGMT", "WIFI",
                                                "VLAN_TRUSTED", "VLAN_UNTRUSTED", "VLAN_GUEST"):
            over[a[2:]] = args[i + 1]; i += 2
        elif cmd == "render" and out is None:
            out = a; i += 1
        else:
            print(f"unknown argument {a}", file=sys.stderr)
            return 2
    try:
        r = plan(read_conf(conf_path), over)
    except PlanError as e:
        print(f"ERROR: {e}", file=sys.stderr)
        return 1
    if cmd == "plan":
        for k in ("WAN", "AP_PORT", "TRUSTED_PORT", "ISOLATED_PORT", "MGMT", "WIFI",
                  "VLAN_TRUSTED", "VLAN_UNTRUSTED", "VLAN_GUEST"):
            print(f'{k}="{r[k]}"')
        return 0
    if not out:
        print("render needs an output directory", file=sys.stderr)
        return 2
    os.makedirs(out, exist_ok=True)
    for name, fn in (("interfaces", interfaces), ("nftables.conf", nftables),
                     ("kea-dhcp4.conf", kea), ("unbound-dazfire.conf", unbound)):
        with open(os.path.join(out, name), "w") as f:
            f.write(fn(r))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
