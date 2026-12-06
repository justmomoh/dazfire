"""Real-packet test for Dazfire 0.10.2: one layout, any access point.

Usage (as root, on a Linux box or VM you can experiment on, never the live firewall):
    sudo python3 e2e_hw.py              (BRNF=0 / BRNF=1 to test both bridge-netfilter modes)

For each of three access points, builds the home network in namespaces and drives
real packets through:
  * the REAL configs from phase1/render.py, brought up with ifup
  * the REAL ruleset after the Phase 4/5 patcher
Access points (on Dazfire's AP port, enp2s0f2):
  plain    any Wi-Fi router in AP mode: everything untagged
  linksys  OpenWrt WRT3200ACM: Home untagged, Things=30 (+ PS5 on LAN 3), Guest=40
  asus     ASUS ExpertWiFi style: Home untagged, Things=30, Guest=40
  tagged   an AP that tags its main network: Home=VLAN 10, with VLAN_TRUSTED=10 set
The first three use the default VLAN_TRUSTED=none: no AP.10 interface exists, so
Dazfire can't reflect untagged broadcasts back onto the cable tagged (the loop that
broke DHCP on a real ASUS EBR63).
Always present: wired Trusted PC (enp2s0f0), Isolated device (enp2s0f1),
management laptop (enp2s0f3), the internet (eno2).
If the kernel has no 802.1Q support, each VLAN is modelled as its own link with
the same interface name; tagging itself is then checked on the real box.
"""
import os
import re
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
KIT = os.path.normpath(os.path.join(HERE, ".."))
NS = ("dzR", "dzW", "dzAP", "dzPC", "dzIso", "dzMgmt", "dzHome", "dzThings", "dzPS5", "dzGuest", "dzTS")
WEB, DOH = "93.184.215.14", "9.9.9.9"
results = []


def sh(cmd, check=True):
    r = subprocess.run(cmd, shell=True, capture_output=True, text=True)
    if check and r.returncode:
        raise SystemExit(f"FAILED: {cmd}\n{r.stdout}\n{r.stderr}")
    return r.stdout


def ns(n, cmd, check=True):
    return sh(f"ip netns exec {n} {cmd}", check)


def check(name, ok, detail=""):
    results.append(ok)
    print(("PASS " if ok else "FAIL ") + name + (f"  [{detail}]" if detail else ""))


CLIENT = r'''
import socket, sys
proto, ip, port = sys.argv[1], sys.argv[2], int(sys.argv[3])
try:
    if proto == "tcp":
        s = socket.create_connection((ip, port), timeout=2); s.sendall(b"hi"); d = s.recv(64)
    else:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(2); s.connect((ip, port)); s.send(b"hi"); d = s.recv(64)
    print("OPEN", d.decode(errors="replace"))
except ConnectionRefusedError: print("REFUSED")
except (socket.timeout, TimeoutError): print("TIMEOUT")
except OSError as e: print("ERR", e.errno)
'''

# answers with a tag naming who answered, so DNS redirection can be proven
SERVER = r'''
import socket, sys, threading
tag = sys.argv[1].encode(); specs = sys.argv[2:]
def tcp(ip, p):
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind((ip, p)); s.listen(50)
    while True:
        c, _ = s.accept()
        try: c.recv(16); c.sendall(tag)
        except OSError: pass
        c.close()
def udp(ip, p):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind((ip, p))
    while True:
        d, a = s.recvfrom(64); s.sendto(tag, a)
for spec in specs:
    proto, ip, p = spec.split(":")
    threading.Thread(target=tcp if proto == "t" else udp, args=(ip, int(p)), daemon=True).start()
threading.Event().wait()
'''


def probe(n, proto, ip, port):
    out = ns(n, f"python3 -c '{CLIENT}' {proto} {ip} {port}").strip()
    return out.split()[0] if out else "NONE", out



PORTS = {"WAN": "eno2", "AP_PORT": "enp2s0f2", "TRUSTED_PORT": "enp2s0f0", "ISOLATED_PORT": "enp2s0f1", "MGMT": "enp2s0f3"}
AP = PORTS["AP_PORT"]
# client -> (vlan or None for untagged, ip, gateway) per access point type
APS = {
    "plain":   {"dzHome": (None, "10.10.10.120"), "dzThings": (None, "10.10.10.121"), "dzPS5": (None, "10.10.10.122")},
    "linksys": {"dzHome": (None, "10.10.10.120"), "dzThings": (30, "10.10.30.120"), "dzPS5": (30, "10.10.30.130"),
                "dzGuest": (40, "10.10.40.120")},
    "asus":    {"dzHome": (None, "10.10.10.120"), "dzThings": (30, "10.10.30.120"), "dzGuest": (40, "10.10.40.120")},
    "tagged":  {"dzHome": (10, "10.10.10.120"), "dzThings": (30, "10.10.30.120"), "dzGuest": (40, "10.10.40.120")},
}
TAGGED = {"tagged"}   # layouts rendered with VLAN_TRUSTED=10


def build(ap_type, tmp, ifaces, rules, vlan_ok):
    for n in NS:
        sh(f"ip netns del {n}", check=False)
    for n in NS:
        sh(f"ip netns add {n}")
        ns(n, "ip link set lo up")

    def link(a, an, b, bn):
        sh(f"ip link add {an} netns {a} type veth peer name {bn} netns {b}")

    link("dzR", PORTS["WAN"], "dzW", "up0")
    link("dzR", PORTS["TRUSTED_PORT"], "dzPC", "eth0")
    link("dzR", PORTS["ISOLATED_PORT"], "dzIso", "eth0")
    link("dzR", PORTS["MGMT"], "dzMgmt", "eth0")
    link("dzR", "tailscale0", "dzTS", "ts0")   # stands in for Tailscale: a phone far away
    link("dzR", AP, "dzAP", "upl")            # untagged traffic on the AP cable
    if vlan_ok:
        for vid in ((10, 30, 40) if ap_type in TAGGED else (30, 40)):
            ns("dzAP", f"ip link add link upl name upl.{vid} type vlan id {vid}")
    else:
        for vid in ((10, 30, 40) if ap_type in TAGGED else (30, 40)):
            link("dzR", f"{AP}.{vid}", "dzAP", f"upl.{vid}")
    # the AP: one bridge per network it serves
    clients = APS[ap_type]
    for key in sorted({v for v, _ in clients.values()}, key=lambda x: x or 0):
        br = f"br{key or 'u'}"
        ns("dzAP", f"ip link add {br} type bridge")
        ns("dzAP", f"ip link set {'upl' if key is None else f'upl.{key}'} master {br}")
        for c, (v, _) in clients.items():
            if v == key:
                port = ("p-" + c[2:])[:15]
                link("dzAP", port, c, "wlan0")
                ns("dzAP", f"ip link set {port} master {br}")
    for l in sh("ip netns exec dzAP ip -o link show").splitlines():
        ns("dzAP", f"ip link set {l.split(':')[1].strip().split('@')[0]} up")

    state = os.path.join(tmp, "ifstate-" + ap_type)
    os.makedirs(state)
    ns("dzR", f"ifup -a -i {ifaces} --state-dir {state}", check=False)
    ns("dzR", f"ip link set {PORTS['WAN']} up")
    ns("dzR", f"ip addr add 198.51.100.1/24 dev {PORTS['WAN']}")
    ns("dzR", "ip route add default via 198.51.100.2")
    ns("dzR", "sysctl -qw net.ipv4.ip_forward=1")
    brnf = os.environ.get("BRNF")
    if brnf in ("0", "1") and os.path.exists("/proc/sys/net/bridge/bridge-nf-call-iptables"):
        ns("dzR", f"sysctl -qw net.bridge.bridge-nf-call-iptables={brnf}", check=False)
    ns("dzR", f"nft -f {rules}")
    ns("dzW", "ip addr add 198.51.100.2/24 dev up0"); ns("dzW", "ip link set up0 up")
    for ip in (WEB, DOH, "8.8.8.8"):
        ns("dzW", f"ip addr add {ip}/32 dev lo")
    ns("dzW", "ip route add 10.10.0.0/16 via 198.51.100.1")
    ns("dzR", "ip addr add 100.64.0.1/32 dev tailscale0"); ns("dzR", "ip link set tailscale0 up")
    ns("dzR", "ip route add 100.100.1.2/32 dev tailscale0")
    ns("dzTS", "ip addr add 100.100.1.2/32 dev ts0"); ns("dzTS", "ip link set ts0 up")
    ns("dzTS", "ip route add 100.64.0.1/32 dev ts0"); ns("dzTS", "ip route add 10.10.10.0/24 via 100.64.0.1")
    hosts = {"dzPC": ("eth0", "10.10.10.110"), "dzIso": ("eth0", "10.10.50.110"), "dzMgmt": ("eth0", "10.10.99.100")}
    hosts.update({c: ("wlan0", ip) for c, (_, ip) in clients.items()})
    for c, (dev, ip) in hosts.items():
        ns(c, f"ip addr add {ip}/24 dev {dev}"); ns(c, f"ip link set {dev} up")
        ns(c, f"ip route add default via {ip.rsplit('.', 1)[0]}.1")
    procs = [subprocess.Popen(["ip", "netns", "exec", "dzW", "python3", "-c", SERVER, "internet",
                               f"t:{WEB}:443", f"t:{DOH}:443", f"u:{DOH}:443", f"t:{WEB}:853", "t:8.8.8.8:53"]),
             subprocess.Popen(["ip", "netns", "exec", "dzR", "python3", "-c", SERVER, "dazfire",
                               "t:0.0.0.0:22", "t:10.10.10.1:8080", "t:0.0.0.0:53", "u:0.0.0.0:53"])]
    for c, (_, ip) in hosts.items():
        procs.append(subprocess.Popen(["ip", "netns", "exec", c, "python3", "-c", SERVER, c, f"t:{ip}:7000"]))
    time.sleep(1.2)
    return procs, hosts


def expect(name, n, proto, ip, port, want, contains=None):
    r, full = probe(n, proto, ip, port)
    check(name, r == want and (contains is None or contains in full), full)


def mac(n, dev="wlan0"):
    return ns(n, f"cat /sys/class/net/{dev}/address").strip()


def access_checks():
    print("  -- 0.10: dashboard allowlist and remote access")
    pc = mac("dzPC", "eth0")
    expect("Remote access off: far-away phone -> dashboard BLOCKED", "dzTS", "tcp", "10.10.10.1", 8080, "TIMEOUT")
    ns("dzR", f"sh -c 'printf \"add element inet filter dz_admin {{ {pc} }}\\nadd element inet filter dz_admin_on "
              f"{{ \\\"br-trusted\\\" }}\\nadd element inet filter dz_remote_if {{ \\\"tailscale0\\\" }}\\n\" | nft -f -'")
    expect("Allowlist on: listed PC -> dashboard", "dzPC", "tcp", "10.10.10.1", 8080, "OPEN")
    expect("Allowlist on: listed PC -> SSH", "dzPC", "tcp", "10.10.10.1", 22, "OPEN")
    expect("Allowlist on: unlisted Trusted phone -> dashboard BLOCKED", "dzHome", "tcp", "10.10.10.1", 8080, "TIMEOUT")
    expect("Allowlist on: unlisted phone -> SSH BLOCKED", "dzHome", "tcp", "10.10.10.1", 22, "TIMEOUT")
    expect("...unlisted phone still has internet and DNS", "dzHome", "tcp", WEB, 443, "OPEN")
    expect("...Management port still works (rescue)", "dzMgmt", "tcp", "10.10.99.1", 22, "OPEN")
    expect("Remote on: far-away phone -> dashboard", "dzTS", "tcp", "10.10.10.1", 8080, "OPEN")
    expect("Remote on: far-away phone -> SSH", "dzTS", "tcp", "10.10.10.1", 22, "OPEN")
    expect("Remote: far-away phone -> Trusted PC BLOCKED (only Dazfire itself)", "dzTS", "tcp", "10.10.10.110", 7000, "TIMEOUT")
    expect("Remote: far-away phone -> DNS on Dazfire BLOCKED", "dzTS", "udp", "10.10.10.1", 53, "TIMEOUT")
    ns("dzR", "sh -c 'printf \"flush set inet filter dz_admin\\nflush set inet filter dz_admin_on\\n"
              "flush set inet filter dz_remote_if\\n\" | nft -f -'")
    expect("Allowlist off again: phone -> dashboard", "dzHome", "tcp", "10.10.10.1", 8080, "OPEN")


def common_checks():
    print("  -- Trusted wired, Isolated port, management, internet")
    expect("Trusted PC -> internet", "dzPC", "tcp", WEB, 443, "OPEN")
    expect("Trusted PC -> dashboard", "dzPC", "tcp", "10.10.10.1", 8080, "OPEN")
    expect("Isolated device -> internet", "dzIso", "tcp", WEB, 443, "OPEN")
    expect("Isolated device DNS to 8.8.8.8 answered by Dazfire", "dzIso", "tcp", "8.8.8.8", 53, "OPEN", "dazfire")
    expect("Isolated -> Trusted PC BLOCKED", "dzIso", "tcp", "10.10.10.110", 7000, "TIMEOUT")
    expect("Isolated -> dashboard BLOCKED", "dzIso", "tcp", "10.10.10.1", 8080, "TIMEOUT")
    expect("Isolated -> SSH BLOCKED", "dzIso", "tcp", "10.10.50.1", 22, "TIMEOUT")
    expect("Trusted PC -> Isolated device BLOCKED (nothing in, either)", "dzPC", "tcp", "10.10.50.110", 7000, "TIMEOUT")
    expect("Isolated -> DoH resolver REJECTED (always)", "dzIso", "tcp", DOH, 443, "REFUSED")
    expect("Mgmt laptop -> SSH 10.10.99.1", "dzMgmt", "tcp", "10.10.99.1", 22, "OPEN")
    expect("Mgmt laptop -> internet BLOCKED", "dzMgmt", "tcp", WEB, 443, "TIMEOUT")
    expect("Mgmt laptop -> Trusted PC BLOCKED", "dzMgmt", "tcp", "10.10.10.110", 7000, "TIMEOUT")
    expect("Internet -> firewall SSH BLOCKED", "dzW", "tcp", "198.51.100.1", 22, "TIMEOUT")
    expect("Internet -> Trusted PC BLOCKED", "dzW", "tcp", "10.10.10.110", 7000, "TIMEOUT")


def plain_checks():
    print("  -- plain AP: one network, groups by MAC")
    expect("Wi-Fi phone (untagged) -> internet", "dzHome", "tcp", WEB, 443, "OPEN")
    expect("Wi-Fi phone -> dashboard", "dzHome", "tcp", "10.10.10.1", 8080, "OPEN")
    expect("Wi-Fi phone <-> wired Trusted PC (same Trusted network)", "dzHome", "tcp", "10.10.10.110", 7000, "OPEN")
    cam = mac("dzThings")
    ns("dzR", f"nft add element inet filter dz_untrusted {{ {cam} }}")
    expect("Camera in Untrusted GROUP -> internet still works", "dzThings", "tcp", WEB, 443, "OPEN")
    expect("Camera in Untrusted group -> dashboard BLOCKED", "dzThings", "tcp", "10.10.10.1", 8080, "TIMEOUT")
    expect("Camera in Untrusted group -> DoH REJECTED", "dzThings", "tcp", DOH, 443, "REFUSED")
    expect("Camera in Untrusted group -> phone on same AP (inside the AP: not Dazfire's to stop)",
           "dzThings", "tcp", "10.10.10.120", 7000, "OPEN")
    ns("dzR", f"nft delete element inet filter dz_untrusted {{ {cam} }}")


def vlan_checks(ap_type):
    print(f"  -- {ap_type}: real separation from VLANs")
    home = "Wi-Fi Home (VLAN 10)" if ap_type in TAGGED else "Wi-Fi Home (untagged)"
    expect(f"{home} -> internet", "dzHome", "tcp", WEB, 443, "OPEN")
    expect(f"{home} -> dashboard", "dzHome", "tcp", "10.10.10.1", 8080, "OPEN")
    expect(f"{home} <-> wired Trusted PC", "dzHome", "tcp", "10.10.10.110", 7000, "OPEN")
    expect("Wi-Fi Things (VLAN 30) -> internet", "dzThings", "tcp", WEB, 443, "OPEN")
    expect("Things -> Trusted phone BLOCKED", "dzThings", "tcp", "10.10.10.120", 7000, "TIMEOUT")
    expect("Things -> dashboard BLOCKED", "dzThings", "tcp", "10.10.10.1", 8080, "TIMEOUT")
    expect("Trusted -> Things allowed (casting, controlling devices)", "dzHome", "tcp", "10.10.30.120", 7000, "OPEN")
    expect("Things -> DoH REJECTED", "dzThings", "tcp", DOH, 443, "REFUSED")
    expect("Things -> Isolated device BLOCKED", "dzThings", "tcp", "10.10.50.110", 7000, "TIMEOUT")
    expect("Wi-Fi Guest (VLAN 40) -> internet", "dzGuest", "tcp", WEB, 443, "OPEN")
    expect("Guest -> Trusted BLOCKED", "dzGuest", "tcp", "10.10.10.110", 7000, "TIMEOUT")
    expect("Guest -> Things BLOCKED", "dzGuest", "tcp", "10.10.30.120", 7000, "TIMEOUT")
    expect("Guest DNS to 8.8.8.8 answered by Dazfire", "dzGuest", "tcp", "8.8.8.8", 53, "OPEN", "dazfire")
    if ap_type == "linksys":
        expect("PS5 on the Linksys LAN 3 (VLAN 30) -> internet", "dzPS5", "tcp", WEB, 443, "OPEN")
        expect("PS5 -> Trusted PC BLOCKED", "dzPS5", "tcp", "10.10.10.110", 7000, "TIMEOUT")
    home_mac = mac("dzHome")
    ns("dzR", f"nft add element inet filter dz_untrusted {{ {home_mac} }}")
    expect("Group on a VLAN AP too: Home device moved to Untrusted -> dashboard BLOCKED",
           "dzHome", "tcp", "10.10.10.1", 8080, "TIMEOUT")
    ns("dzR", f"nft delete element inet filter dz_untrusted {{ {home_mac} }}")
    cam = mac("dzThings")
    ns("dzR", f"nft add element inet filter dz_quarantine {{ {cam} }}")
    expect("Quarantined Things camera -> internet BLOCKED", "dzThings", "tcp", WEB, 443, "TIMEOUT")
    ns("dzR", f"nft delete element inet filter dz_quarantine {{ {cam} }}")


def main():
    if os.geteuid() != 0:
        raise SystemExit("run as root")
    tmp = tempfile.mkdtemp()
    sysfs = os.path.join(tmp, "sys")
    for n in PORTS.values():
        os.makedirs(os.path.join(sysfs, n, "device"))
        open(os.path.join(sysfs, n, "type"), "w").write("1\n")
    args = " ".join(f"--{k} {v}" for k, v in PORTS.items())
    sh(f"DZ_SYSFS={sysfs} python3 -B {KIT}/phase1/render.py render {tmp} {args}")
    ifaces, rules = os.path.join(tmp, "interfaces"), os.path.join(tmp, "nftables.conf")
    t10 = os.path.join(tmp, "t10")
    sh(f"DZ_SYSFS={sysfs} python3 -B {KIT}/phase1/render.py render {t10} {args} --VLAN_TRUSTED 10")
    itext = open(ifaces).read()
    check("Default (VLAN_TRUSTED=none): no AP.10 interface, br-trusted = AP + wired port",
          f"{AP}.10" not in itext and re.search(rf"bridge_ports {AP} {PORTS['TRUSTED_PORT']}\n", itext) is not None)
    t10text = open(os.path.join(t10, "interfaces")).read()
    check("VLAN_TRUSTED=10: AP.10 is created and joins br-trusted",
          f"auto {AP}.10" in t10text and f"bridge_ports {AP} {AP}.10 {PORTS['TRUSTED_PORT']}" in t10text)
    bad = subprocess.run(f"DZ_SYSFS={sysfs} python3 -B {KIT}/phase1/render.py plan {args} --VLAN_TRUSTED 30",
                         shell=True, capture_output=True, text=True)
    check("VLAN_TRUSTED equal to the Untrusted VLAN is refused", bad.returncode != 0 and "differ" in bad.stderr)
    import json
    kea = json.loads(re.sub(r"^\s*//.*$", "", open(os.path.join(tmp, "kea-dhcp4.conf")).read(), flags=re.M))["Dhcp4"]
    check("Kea: Trusted, Untrusted, Guest, Isolated and Mgmt subnets",
          [s["id"] for s in kea["subnet4"]] == [10, 30, 40, 50, 99], str(kea["interfaces-config"]))
    inc = os.path.join(tmp, "doh-v4.nft")
    open(inc, "w").write(f"add element inet filter dz_doh_v4 {{ {DOH}, 1.1.1.1 }}\n")
    patcher = next(p for p in (f"{KIT}/phase5/patch_nft.py", f"{KIT}/../phase5-seal/patch_nft.py") if os.path.exists(p))
    sh(f"python3 -B {patcher} {rules} {rules}.p1 --lan-policy log")
    sh(f"python3 -B {patcher} {rules}.p1 {rules}.p2 --lan-policy log")
    check("Phase 4/5 patch is idempotent on the new layout", open(rules + ".p1").read() == open(rules + ".p2").read())
    text = open(rules + ".p1").read()
    check("Untrusted, Guest and Isolated are always DoH-blocked",
          re.search(r"set dz_doh_block_if \{\s*type ifname\s*elements = \{ \$IOT, \$GUEST, \$ISO \}", text) is not None)
    acc = os.path.join(tmp, "access.nft")
    open(acc, "w").write("# empty: allowlist off, remote off\n")
    open(rules, "w").write(text.replace("/etc/dazfire/doh/doh-v4.nft", inc).replace("/etc/dazfire/fw/access.nft", acc))
    r10 = os.path.join(t10, "nftables.conf")
    sh(f"python3 -B {patcher} {r10} {r10}.p1 --lan-policy log")
    open(r10, "w").write(open(r10 + ".p1").read().replace("/etc/dazfire/doh/doh-v4.nft", inc)
                         .replace("/etc/dazfire/fw/access.nft", acc))
    variant = {False: (ifaces, rules), True: (os.path.join(t10, "interfaces"), r10)}
    vlan_ok = subprocess.run("ip netns add dzVT && ip netns exec dzVT ip link add vt type veth peer name vtb && "
                             "ip netns exec dzVT ip link add link vt name vt.5 type vlan id 5",
                             shell=True, capture_output=True).returncode == 0
    sh("ip netns del dzVT", check=False)
    print("(br_netfilter mode: BRNF=" + os.environ.get("BRNF", "unset") + "; VLANs modelled as " +
          ("real 802.1Q)" if vlan_ok else "one link per VLAN: no 802.1Q in this kernel)"))

    for ap_type in ("plain", "linksys", "asus", "tagged"):
        print(f"\n== Access point: {ap_type}")
        ifaces, rules = variant[ap_type in TAGGED]
        procs, _ = build(ap_type, tmp, ifaces, rules, vlan_ok)
        try:
            addrs = ns("dzR", "ip -br addr")
            check("ifup: Trusted 10.10.10.1, Untrusted 10.10.30.1, Guest 10.10.40.1, Isolated 10.10.50.1, Mgmt 10.10.99.1",
                  all(a in addrs for a in ("10.10.10.1/24", "10.10.30.1/24", "10.10.40.1/24", "10.10.50.1/24", "10.10.99.1/24")),
                  addrs.replace("\n", " | ")[:300])
            members = ns("dzR", "ip -br link show master br-trusted")
            want = (AP, f"{AP}.10", PORTS["TRUSTED_PORT"]) if ap_type in TAGGED else (AP, PORTS["TRUSTED_PORT"])
            has = lambda p: f"{p}@" in members or f"{p} " in members
            check("br-trusted = " + " + ".join(want) + ("" if ap_type in TAGGED else f" (no {AP}.10)"),
                  all(has(p) for p in want) and (ap_type in TAGGED or not has(f"{AP}.10")),
                  members.replace("\n", " | "))
            common_checks()
            if ap_type == "asus":
                access_checks()
            if ap_type == "plain":
                plain_checks()
            else:
                vlan_checks(ap_type)
        finally:
            for p in procs:
                p.kill()
            for n in NS:
                sh(f"ip netns del {n}", check=False)
    print(f"\n{sum(results)}/{len(results)} checks passed")
    sys.exit(0 if all(results) else 1)


if __name__ == "__main__":
    main()
