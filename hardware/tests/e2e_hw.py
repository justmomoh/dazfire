"""Real-packet test for the Dazfire hardware edition (zones, VLAN trunk, guest, mgmt).

Usage (as root, on a Linux box or VM you can experiment on, never the live firewall):
    sudo python3 e2e_hw.py

Builds the home network in network namespaces and drives real packets through:
  * the REAL /etc/network/interfaces (rendered from ports.conf), brought up with ifup
  * the REAL ruleset (rendered from the template, then the Phase 4/5 patcher)
Namespaces:
  dzR      Dazfire (eno2 WAN, enp2s0f0 Trusted, enp2s0f1 Untrusted, enp2s0f2.* trunk, enp2s0f3 Mgmt)
  dzW      the internet: 93.184.215.14 web server, 9.9.9.9 DoH resolver
  dzTP     wired Trusted PC          dzUP   wired Untrusted device
  dzHome   Wi-Fi "Home" (VLAN 10)    dzThings  Wi-Fi "Things" (VLAN 30)
  dzPS5    PS5 on the AP's LAN 3 (VLAN 30)
  dzGuest  Wi-Fi "Guest" (VLAN 40)   dzMgmt rescue laptop on the Mgmt port
  dzRogue  something plugged into the trunk WITHOUT a VLAN tag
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
NS = ("dzR", "dzW", "dzTP", "dzUP", "dzHome", "dzThings", "dzPS5", "dzGuest", "dzMgmt", "dzRogue", "dzAP")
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


def render(src, dst, ports):
    text = open(src).read()
    guest = f'{ports["TRUNK"]}.{ports["VLAN_GUEST"]}'
    for k, v in {**ports, "GUEST": guest}.items():
        text = text.replace(f"@{k}@", v)
    assert not re.search(r"@[A-Z_]+@", text), "unrendered placeholder"
    open(dst, "w").write(text)


def main():
    if os.geteuid() != 0:
        raise SystemExit("run as root")
    ports = {}
    for line in open(os.path.join(KIT, "phase1-hw", "ports.conf")):
        m = re.match(r"^([A-Z_]+)=(\S*)", line)
        if m:
            ports[m.group(1)] = m.group(2)
    tmp = tempfile.mkdtemp()
    ifaces, rules = os.path.join(tmp, "interfaces"), os.path.join(tmp, "rules.nft")
    render(os.path.join(KIT, "phase1-hw", "templates", "interfaces"), ifaces, ports)
    render(os.path.join(KIT, "phase1-hw", "templates", "nftables.conf"), rules, ports)
    inc = os.path.join(tmp, "doh-v4.nft")
    open(inc, "w").write(f"add element inet filter dz_doh_v4 {{ {DOH}, 1.1.1.1 }}\n")
    patcher = next(p for p in (f"{KIT}/phase5/patch_nft.py", f"{KIT}/../phase5-seal/patch_nft.py") if os.path.exists(p))
    sh(f"python3 -B {patcher} {rules} {rules} --lan-policy log")
    text = open(rules).read().replace("/etc/dazfire/doh/doh-v4.nft", inc)
    open(rules, "w").write(text)

    T, V10, V30, V40 = ports["TRUNK"], ports["VLAN_TRUSTED"], ports["VLAN_UNTRUSTED"], ports["VLAN_GUEST"]
    for n in NS:
        sh(f"ip netns del {n}", check=False)
    for n in NS:
        sh(f"ip netns add {n}")
        ns(n, "ip link set lo up")
    vlan_ok = subprocess.run("ip netns exec dzAP ip link add vtest type veth peer name vtestb && "
                             "ip netns exec dzAP ip link add link vtest name vtest.5 type vlan id 5",
                             shell=True, capture_output=True).returncode == 0
    sh("ip netns exec dzAP ip link del vtest", check=False)

    def link(a, an, b, bn):
        sh(f"ip link add {an} netns {a} type veth peer name {bn} netns {b}")

    link("dzR", ports["WAN"], "dzW", "up0")
    link("dzR", ports["TRUSTED_PORT"], "dzTP", "eth0")
    link("dzR", ports["UNTRUSTED_PORT"], "dzUP", "eth0")
    link("dzR", ports["MGMT"], "dzMgmt", "eth0")
    if vlan_ok:   # real 802.1Q trunk; the AP namespace un-tags per VLAN
        link("dzR", T, "dzAP", "wan")
        for vid in (V10, V30, V40):
            ns("dzAP", f"ip link add link wan name wan.{vid} type vlan id {vid}")
    else:         # model each VLAN as its own link carrying the same interface name
        link("dzR", T, "dzAP", "wan")
        for vid in (V10, V30, V40):
            link("dzR", f"{T}.{vid}", "dzAP", f"wan.{vid}")
    # the AP: one bridge per VLAN, like OpenWrt's bridge VLANs
    for vid, clients in ((V10, ["dzHome"]), (V30, ["dzThings", "dzPS5"]), (V40, ["dzGuest"])):
        ns("dzAP", f"ip link add br{vid} type bridge")
        ns("dzAP", f"ip link set wan.{vid} master br{vid}")
        for c in clients:
            link("dzAP", f"p-{c[2:]}"[:15], c, "wlan0")
            ns("dzAP", f"ip link set {('p-' + c[2:])[:15]} master br{vid}")
    link("dzAP", "p-rogue", "dzRogue", "eth0")      # untagged port on the trunk side
    ns("dzAP", "ip link add brnat type bridge")
    ns("dzAP", "ip link set wan master brnat")
    ns("dzAP", "ip link set p-rogue master brnat")
    for l in sh("ip netns exec dzAP ip -o link show").splitlines():
        name = l.split(":")[1].strip().split("@")[0]
        ns("dzAP", f"ip link set {name} up")

    # Dazfire: the real interfaces file through ifup (bridges, VLAN members, mgmt)
    state = os.path.join(tmp, "ifstate")
    os.makedirs(state)
    out = ns("dzR", f"ifup -a -i {ifaces} --state-dir {state}", check=False)
    for i in (ports["WAN"],):
        ns("dzR", f"ip link set {i} up")
    ns("dzR", f"ip addr add 198.51.100.1/24 dev {ports['WAN']}")   # stands in for the WAN DHCP lease
    ns("dzR", "ip route add default via 198.51.100.2")
    ns("dzR", "sysctl -qw net.ipv4.ip_forward=1")
    brnf = os.environ.get("BRNF")     # BRNF=0 / BRNF=1: test both br_netfilter modes
    if brnf in ("0", "1") and os.path.exists("/proc/sys/net/bridge/bridge-nf-call-iptables"):
        ns("dzR", f"sysctl -qw net.bridge.bridge-nf-call-iptables={brnf}", check=False)
    mode = ns("dzR", "cat /proc/sys/net/bridge/bridge-nf-call-iptables", check=False).strip() or "n/a"
    print(f"(br_netfilter bridge-nf-call-iptables = {mode})")
    addrs = ns("dzR", "ip -br addr")
    check("ifup brought up br-trusted 10.10.10.1, br-untrusted 10.10.30.1, guest 10.10.40.1, mgmt 10.10.99.1",
          all(a in addrs for a in ("10.10.10.1/24", "10.10.30.1/24", "10.10.40.1/24", "10.10.99.1/24")),
          addrs.replace("\n", " | ")[:300])
    br = ns("dzR", "ip -br link show master br-trusted") + ns("dzR", "ip -br link show master br-untrusted")
    check("bridges hold the wired port + the right VLAN",
          f"{ports['TRUSTED_PORT']}" in br and f"{T}.{V10}" in br and f"{ports['UNTRUSTED_PORT']}" in br and f"{T}.{V30}" in br,
          br.replace("\n", " | "))
    ns("dzR", f"nft -f {rules}")

    # internet
    ns("dzW", "ip addr add 198.51.100.2/24 dev up0"); ns("dzW", "ip link set up0 up")
    for ip in (WEB, DOH, "8.8.8.8"):
        ns("dzW", f"ip addr add {ip}/32 dev lo")
    ns("dzW", "ip route add 10.10.0.0/16 via 198.51.100.1")
    clients = {"dzTP": ("10.10.10.110", "10.10.10.1"), "dzHome": ("10.10.10.120", "10.10.10.1"),
               "dzUP": ("10.10.30.110", "10.10.30.1"), "dzThings": ("10.10.30.120", "10.10.30.1"),
               "dzPS5": ("10.10.30.130", "10.10.30.1"), "dzGuest": ("10.10.40.120", "10.10.40.1"),
               "dzMgmt": ("10.10.99.100", "10.10.99.1"), "dzRogue": ("10.10.10.200", "10.10.10.1")}
    for c, (ip, gw) in clients.items():
        dev = "wlan0" if c in ("dzHome", "dzThings", "dzPS5", "dzGuest") else "eth0"
        ns(c, f"ip addr add {ip}/24 dev {dev}"); ns(c, f"ip link set {dev} up")
        ns(c, f"ip route add default via {gw}")
    procs = [subprocess.Popen(["ip", "netns", "exec", "dzW", "python3", "-c", SERVER, "internet",
                               f"t:{WEB}:443", f"t:{DOH}:443", f"u:{DOH}:443", f"t:{WEB}:853", "t:8.8.8.8:53"]),
             subprocess.Popen(["ip", "netns", "exec", "dzR", "python3", "-c", SERVER, "dazfire",
                               "t:0.0.0.0:22", "t:10.10.10.1:8080", "t:0.0.0.0:53", "u:0.0.0.0:53"])]
    for c, (ip, _) in clients.items():
        procs.append(subprocess.Popen(["ip", "netns", "exec", c, "python3", "-c", SERVER, c, f"t:{ip}:7000"]))
    time.sleep(1.2)

    def expect(name, n, proto, ip, port, want, contains=None):
        r, full = probe(n, proto, ip, port)
        ok = r == want and (contains is None or contains in full)
        check(name, ok, full)

    try:
        print("\n-- zones and the internet")
        expect("Trusted wired PC -> internet", "dzTP", "tcp", WEB, 443, "OPEN")
        expect("Wi-Fi 'Home' (VLAN 10) -> internet", "dzHome", "tcp", WEB, 443, "OPEN")
        expect("Wi-Fi 'Things' (VLAN 30) -> internet", "dzThings", "tcp", WEB, 443, "OPEN")
        expect("PS5 on AP LAN 3 (VLAN 30) -> internet", "dzPS5", "tcp", WEB, 443, "OPEN")
        expect("Wi-Fi 'Guest' (VLAN 40) -> internet", "dzGuest", "tcp", WEB, 443, "OPEN")

        print("\n-- same zone, wired + wireless are one network")
        expect("Wi-Fi 'Home' <-> Trusted wired PC (bridged, same zone)", "dzHome", "tcp", "10.10.10.110", 7000, "OPEN")
        expect("Wi-Fi 'Things' <-> wired Untrusted device (bridged)", "dzThings", "tcp", "10.10.30.110", 7000, "OPEN")

        print("\n-- isolation between zones")
        expect("Trusted -> Untrusted allowed (casting, controlling devices)", "dzHome", "tcp", "10.10.30.120", 7000, "OPEN")
        expect("Untrusted Wi-Fi -> Trusted PC BLOCKED", "dzThings", "tcp", "10.10.10.110", 7000, "TIMEOUT")
        expect("PS5 -> Trusted Wi-Fi phone BLOCKED", "dzPS5", "tcp", "10.10.10.120", 7000, "TIMEOUT")
        expect("Guest -> Trusted BLOCKED", "dzGuest", "tcp", "10.10.10.110", 7000, "TIMEOUT")
        expect("Guest -> Untrusted BLOCKED", "dzGuest", "tcp", "10.10.30.120", 7000, "TIMEOUT")
        expect("Trusted -> Guest BLOCKED (nothing internal, either direction)", "dzHome", "tcp", "10.10.40.120", 7000, "TIMEOUT")
        expect("Untagged device on the trunk reaches nothing", "dzRogue", "tcp", "10.10.10.1", 22, "TIMEOUT")

        print("\n-- the firewall itself")
        expect("Trusted -> SSH", "dzHome", "tcp", "10.10.10.1", 22, "OPEN")
        expect("Trusted -> dashboard :8080", "dzHome", "tcp", "10.10.10.1", 8080, "OPEN")
        expect("Untrusted -> SSH BLOCKED", "dzThings", "tcp", "10.10.30.1", 22, "TIMEOUT")
        expect("Untrusted -> dashboard BLOCKED", "dzThings", "tcp", "10.10.10.1", 8080, "TIMEOUT")
        expect("Guest -> SSH BLOCKED", "dzGuest", "tcp", "10.10.40.1", 22, "TIMEOUT")
        expect("Guest -> dashboard BLOCKED", "dzGuest", "tcp", "10.10.10.1", 8080, "TIMEOUT")
        expect("Guest -> its own DNS (10.10.40.1:53)", "dzGuest", "udp", "10.10.40.1", 53, "OPEN", "dazfire")
        expect("Guest DNS to 8.8.8.8 is answered by Dazfire (hijacked)", "dzGuest", "tcp", "8.8.8.8", 53, "OPEN", "dazfire")
        expect("Untrusted DNS to 8.8.8.8 answered by Dazfire", "dzThings", "tcp", "8.8.8.8", 53, "OPEN", "dazfire")

        print("\n-- management port")
        expect("Mgmt laptop -> SSH 10.10.99.1", "dzMgmt", "tcp", "10.10.99.1", 22, "OPEN")
        expect("Mgmt laptop -> internet BLOCKED", "dzMgmt", "tcp", WEB, 443, "TIMEOUT")
        expect("Mgmt laptop -> Trusted devices BLOCKED", "dzMgmt", "tcp", "10.10.10.110", 7000, "TIMEOUT")
        expect("Mgmt laptop -> dashboard BLOCKED (use an SSH tunnel)", "dzMgmt", "tcp", "10.10.10.1", 8080, "TIMEOUT")

        print("\n-- from the internet")
        expect("Internet -> firewall SSH BLOCKED", "dzW", "tcp", "198.51.100.1", 22, "TIMEOUT")
        expect("Internet -> Trusted PC BLOCKED", "dzW", "tcp", "10.10.10.110", 7000, "TIMEOUT")

        print("\n-- encrypted-DNS bypass (Phase 5 rules on the hardware layout)")
        expect("Guest -> DoH resolver REJECTED", "dzGuest", "tcp", DOH, 443, "REFUSED")
        expect("Untrusted Wi-Fi -> DoH resolver REJECTED", "dzThings", "tcp", DOH, 443, "REFUSED")
        expect("PS5 -> DoH over HTTP/3 (UDP 443) REJECTED", "dzPS5", "udp", DOH, 443, "REFUSED")
        expect("Guest -> DoT (853) to any server REJECTED", "dzGuest", "tcp", WEB, 853, "REFUSED")
        expect("Trusted (policy: log) -> DoH resolver allowed", "dzHome", "tcp", DOH, 443, "OPEN")
        ns("dzR", "sh -c 'printf \"flush set inet filter dz_doh_block_if\\nflush set inet filter dz_doh_watch_if\\n"
                  f"add element inet filter dz_doh_block_if {{ \\\"br-untrusted\\\", \\\"{T}.{V40}\\\", \\\"br-trusted\\\" }}\\n\" | nft -f -'")
        expect("LAN policy -> block (live): Trusted DoH now REJECTED", "dzHome", "tcp", DOH, 443, "REFUSED")
        expect("...and Guest still REJECTED after the switch", "dzGuest", "tcp", DOH, 443, "REFUSED")

        print("\n-- response actions on Wi-Fi devices (Phase 4 sets on the hardware layout)")
        mac = ns("dzThings", "cat /sys/class/net/wlan0/address").strip()
        ns("dzR", f"nft add element inet filter dz_quarantine {{ {mac} }}")
        expect("Quarantined Wi-Fi door sensor -> internet BLOCKED", "dzThings", "tcp", WEB, 443, "TIMEOUT")
        expect("...other Untrusted devices unaffected (PS5 online)", "dzPS5", "tcp", WEB, 443, "OPEN")
        ns("dzR", f"nft delete element inet filter dz_quarantine {{ {mac} }}")
        expect("Released from quarantine -> internet again", "dzThings", "tcp", WEB, 443, "OPEN")
        ps5 = ns("dzPS5", "cat /sys/class/net/wlan0/address").strip()
        ns("dzR", f"nft add element inet filter dz_noinet {{ {ps5} }}")
        expect("'No internet' on the PS5 -> internet BLOCKED", "dzPS5", "tcp", WEB, 443, "TIMEOUT")
        expect("...but Trusted can still reach it locally", "dzHome", "tcp", "10.10.30.130", 7000, "OPEN")
        ns("dzR", f"nft delete element inet filter dz_noinet {{ {ps5} }}")

        print("\n-- 0.6 Untrusted group on the hardware layout (a Home Wi-Fi device moved by MAC)")
        home = ns("dzHome", "cat /sys/class/net/wlan0/address").strip()
        ns("dzR", f"nft add element inet filter dz_untrusted {{ {home} }}")
        expect("Grouped Untrusted (on Home Wi-Fi) -> dashboard BLOCKED", "dzHome", "tcp", "10.10.10.1", 8080, "TIMEOUT")
        expect("Grouped Untrusted -> SSH BLOCKED", "dzHome", "tcp", "10.10.10.1", 22, "TIMEOUT")
        expect("Grouped Untrusted -> internet still works", "dzHome", "tcp", WEB, 443, "OPEN")
        expect("...wired Trusted PC still reaches the dashboard", "dzTP", "tcp", "10.10.10.1", 8080, "OPEN")
        ns("dzR", f"nft delete element inet filter dz_untrusted {{ {home} }}")

        cnt = ns("dzR", "nft list chain inet filter forward")
        check("forward chain drop counter recorded the blocked attempts",
              bool(re.search(r"counter packets [1-9]\d* bytes \d+ drop", cnt)))
        print(f"\n(VLAN tagging modelled as {'real 802.1Q' if vlan_ok else 'one link per VLAN (kernel has no 802.1Q here)'})")
    finally:
        for p in procs:
            p.kill()
        for n in NS:
            sh(f"ip netns del {n}", check=False)
    print(f"\n{sum(results)}/{len(results)} checks passed")
    sys.exit(0 if all(results) else 1)


if __name__ == "__main__":
    main()
