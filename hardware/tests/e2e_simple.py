"""Real-packet test for Dazfire SIMPLE MODE (one flat network, groups by MAC).

Usage (as root, on a Linux box or VM you can experiment on, never the live firewall):
    sudo python3 e2e_simple.py          (BRNF=0 / BRNF=1 to test both bridge-netfilter modes)

Builds the network in namespaces and drives real packets through:
  * the REAL configs written by simple/install.sh --render-only, brought up with ifup
  * the REAL ruleset after the Phase 4/5 patcher (0.6: Untrusted group)
Namespaces:
  dzR  Dazfire (eno2 WAN; enp2s0f0-3 bridged into br-lan)   dzW  the internet
  dzAP an ordinary Wi-Fi router in access-point mode (a plain bridge, no VLANs)
  dzPC wired PC   dzPS5 wired console   dzLaptop and dzCam on the AP's Wi-Fi
"""
import os
import re
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
KIT = os.path.normpath(os.path.join(HERE, ".."))
NS = ("dzR", "dzW", "dzAP", "dzPC", "dzPS5", "dzLaptop", "dzCam")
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



WAN, LANS = "eno2", ["enp2s0f0", "enp2s0f1", "enp2s0f2", "enp2s0f3"]


def main():
    if os.geteuid() != 0:
        raise SystemExit("run as root")
    tmp = tempfile.mkdtemp()
    sh(f"{KIT}/simple/install.sh --render-only {tmp} --wan {WAN} --lan '{' '.join(LANS)}'")
    ifaces, rules = os.path.join(tmp, "interfaces"), os.path.join(tmp, "nftables.conf")
    kea = re.sub(r"^\s*//.*$", "", open(os.path.join(tmp, "kea-dhcp4.conf")).read(), flags=re.M)
    import json
    k = json.loads(kea)["Dhcp4"]
    check("Kea config is valid JSON: one subnet on br-lan",
          k["interfaces-config"]["interfaces"] == ["br-lan"] and len(k["subnet4"]) == 1)
    inc = os.path.join(tmp, "doh-v4.nft")
    open(inc, "w").write(f"add element inet filter dz_doh_v4 {{ {DOH}, 1.1.1.1 }}\n")
    patcher = next(p for p in (f"{KIT}/phase5/patch_nft.py", f"{KIT}/../phase5-seal/patch_nft.py") if os.path.exists(p))
    sh(f"python3 -B {patcher} {rules} {rules}.p1 --lan-policy log")
    sh(f"python3 -B {patcher} {rules}.p1 {rules}.p2 --lan-policy log")
    check("Phase 4/5 patch on the simple ruleset is idempotent", open(rules + ".p1").read() == open(rules + ".p2").read())
    text = open(rules + ".p1").read()
    check("simple mode: no interface is always DoH-blocked (groups do it by MAC)",
          re.search(r"set dz_doh_block_if \{\s*type ifname\s*\}", text) is not None)
    open(rules, "w").write(text.replace("/etc/dazfire/doh/doh-v4.nft", inc))

    for n in NS:
        sh(f"ip netns del {n}", check=False)
    for n in NS:
        sh(f"ip netns add {n}")
        ns(n, "ip link set lo up")

    def link(a, an, b, bn):
        sh(f"ip link add {an} netns {a} type veth peer name {bn} netns {b}")

    link("dzR", WAN, "dzW", "up0")
    link("dzR", LANS[0], "dzPC", "eth0")         # wired PC
    link("dzR", LANS[1], "dzPS5", "eth0")        # wired console
    link("dzR", LANS[2], "dzAP", "lan1")         # consumer Wi-Fi router in AP mode
    sh(f"ip link add {LANS[3]} netns dzR type veth peer name unplugged netns dzR")   # nothing plugged in
    ns("dzAP", "ip link add br0 type bridge")    # AP mode = one plain bridge, no VLANs
    ns("dzAP", "ip link set lan1 master br0")
    for c in ("dzLaptop", "dzCam"):
        link("dzAP", "p-" + c[2:], c, "wlan0")
        ns("dzAP", f"ip link set p-{c[2:]} master br0")
    for l in sh("ip netns exec dzAP ip -o link show").splitlines():
        ns("dzAP", f"ip link set {l.split(':')[1].strip().split('@')[0]} up")

    state = os.path.join(tmp, "ifstate")
    os.makedirs(state)
    ns("dzR", f"ifup -a -i {ifaces} --state-dir {state}", check=False)
    ns("dzR", f"ip link set {WAN} up")
    ns("dzR", f"ip addr add 198.51.100.1/24 dev {WAN}")    # stands in for the WAN DHCP lease
    ns("dzR", "ip route add default via 198.51.100.2")
    ns("dzR", "sysctl -qw net.ipv4.ip_forward=1")
    brnf = os.environ.get("BRNF")
    if brnf in ("0", "1") and os.path.exists("/proc/sys/net/bridge/bridge-nf-call-iptables"):
        ns("dzR", f"sysctl -qw net.bridge.bridge-nf-call-iptables={brnf}", check=False)
    print("(br_netfilter bridge-nf-call-iptables = " +
          (ns("dzR", "cat /proc/sys/net/bridge/bridge-nf-call-iptables", check=False).strip() or "n/a") + ")")
    addrs = ns("dzR", "ip -br addr")
    check("ifup brought up br-lan 10.10.10.1", "10.10.10.1/24" in addrs, addrs.replace("\n", " | ")[:200])
    members = ns("dzR", "ip -br link show master br-lan")
    check("all four home ports are in br-lan", all(p in members for p in LANS), members.replace("\n", " | "))
    ns("dzR", f"nft -f {rules}")

    ns("dzW", "ip addr add 198.51.100.2/24 dev up0"); ns("dzW", "ip link set up0 up")
    for ip in (WEB, DOH, "8.8.8.8"):
        ns("dzW", f"ip addr add {ip}/32 dev lo")
    ns("dzW", "ip route add 10.10.0.0/16 via 198.51.100.1")
    clients = {"dzPC": "10.10.10.110", "dzPS5": "10.10.10.111", "dzLaptop": "10.10.10.120", "dzCam": "10.10.10.121"}
    for c, ip in clients.items():
        dev = "wlan0" if c in ("dzLaptop", "dzCam") else "eth0"
        ns(c, f"ip addr add {ip}/24 dev {dev}"); ns(c, f"ip link set {dev} up")
        ns(c, "ip route add default via 10.10.10.1")
    procs = [subprocess.Popen(["ip", "netns", "exec", "dzW", "python3", "-c", SERVER, "internet",
                               f"t:{WEB}:443", f"t:{DOH}:443", f"u:{DOH}:443", f"t:{WEB}:853", "t:8.8.8.8:53"]),
             subprocess.Popen(["ip", "netns", "exec", "dzR", "python3", "-c", SERVER, "dazfire",
                               "t:0.0.0.0:22", "t:10.10.10.1:8080", "t:0.0.0.0:53", "u:0.0.0.0:53"])]
    for c, ip in clients.items():
        procs.append(subprocess.Popen(["ip", "netns", "exec", c, "python3", "-c", SERVER, c, f"t:{ip}:7000"]))
    time.sleep(1.2)

    def expect(name, n, proto, ip, port, want, contains=None):
        r, full = probe(n, proto, ip, port)
        check(name, r == want and (contains is None or contains in full), full)

    def mac(n, dev):
        return ns(n, f"cat /sys/class/net/{dev}/address").strip()

    try:
        print("\n-- one home network, any Wi-Fi router in AP mode")
        for c in clients:
            expect(f"{c[2:]} -> internet", c, "tcp", WEB, 443, "OPEN")
        expect("Wi-Fi laptop <-> wired PC (through Dazfire's bridge)", "dzLaptop", "tcp", "10.10.10.110", 7000, "OPEN")
        expect("Wi-Fi camera <-> Wi-Fi laptop (inside the AP: Dazfire never sees it)", "dzCam", "tcp", "10.10.10.120", 7000, "OPEN")
        expect("Laptop -> dashboard :8080", "dzLaptop", "tcp", "10.10.10.1", 8080, "OPEN")
        expect("Laptop -> SSH", "dzLaptop", "tcp", "10.10.10.1", 22, "OPEN")
        expect("Camera DNS to 8.8.8.8 answered by Dazfire (hijacked)", "dzCam", "tcp", "8.8.8.8", 53, "OPEN", "dazfire")
        expect("Trusted (policy: log) -> DoH allowed", "dzLaptop", "tcp", DOH, 443, "OPEN")

        print("\n-- from the internet")
        expect("Internet -> firewall SSH BLOCKED", "dzW", "tcp", "198.51.100.1", 22, "TIMEOUT")
        expect("Internet -> dashboard BLOCKED", "dzW", "tcp", "198.51.100.1", 8080, "TIMEOUT")
        expect("Internet -> PC BLOCKED", "dzW", "tcp", "10.10.10.110", 7000, "TIMEOUT")

        print("\n-- 'Move to Untrusted' (what an approved untrust_device rule does)")
        cam, ps5 = mac("dzCam", "wlan0"), mac("dzPS5", "eth0")
        ns("dzR", f"nft add element inet filter dz_untrusted {{ {cam}, {ps5} }}")
        expect("Untrusted camera -> internet still works", "dzCam", "tcp", WEB, 443, "OPEN")
        expect("Untrusted camera -> DNS still works", "dzCam", "udp", "10.10.10.1", 53, "OPEN", "dazfire")
        expect("Untrusted camera -> dashboard BLOCKED", "dzCam", "tcp", "10.10.10.1", 8080, "TIMEOUT")
        expect("Untrusted camera -> SSH BLOCKED", "dzCam", "tcp", "10.10.10.1", 22, "TIMEOUT")
        expect("Untrusted camera -> DoH resolver REJECTED", "dzCam", "tcp", DOH, 443, "REFUSED")
        expect("Untrusted camera -> DoH over HTTP/3 (UDP 443) REJECTED", "dzCam", "udp", DOH, 443, "REFUSED")
        expect("Untrusted camera -> DoT (853) anywhere REJECTED", "dzCam", "tcp", WEB, 853, "REFUSED")
        expect("Untrusted wired PS5 -> dashboard BLOCKED", "dzPS5", "tcp", "10.10.10.1", 8080, "TIMEOUT")
        expect("Untrusted wired PS5 -> internet still works", "dzPS5", "tcp", WEB, 443, "OPEN")
        expect("...Trusted laptop unaffected: dashboard", "dzLaptop", "tcp", "10.10.10.1", 8080, "OPEN")
        expect("...Trusted laptop unaffected: DoH (log policy)", "dzLaptop", "tcp", DOH, 443, "OPEN")
        ns("dzR", f"nft delete element inet filter dz_untrusted {{ {cam} }}")
        expect("Back to Trusted -> camera reaches the dashboard again", "dzCam", "tcp", "10.10.10.1", 8080, "OPEN")
        ns("dzR", f"nft delete element inet filter dz_untrusted {{ {ps5} }}")

        print("\n-- other approved actions")
        ns("dzR", f"nft add element inet filter dz_quarantine {{ {cam} }}")
        expect("Quarantined camera -> internet BLOCKED", "dzCam", "tcp", WEB, 443, "TIMEOUT")
        expect("...laptop on the same Wi-Fi unaffected", "dzLaptop", "tcp", WEB, 443, "OPEN")
        ns("dzR", f"nft delete element inet filter dz_quarantine {{ {cam} }}")
        ns("dzR", f"nft add element inet filter dz_noinet {{ {ps5} }}")
        expect("'No internet' on the PS5 -> internet BLOCKED", "dzPS5", "tcp", WEB, 443, "TIMEOUT")
        expect("...but the laptop can still reach it locally", "dzLaptop", "tcp", "10.10.10.111", 7000, "OPEN")
        ns("dzR", f"nft delete element inet filter dz_noinet {{ {ps5} }}")
        ns("dzR", "sh -c 'printf \"flush set inet filter dz_doh_block_if\\nflush set inet filter dz_doh_watch_if\\n"
                  "add element inet filter dz_doh_block_if { \\\"br-lan\\\" }\\n\" | nft -f -'")
        expect("LAN DoH policy -> block (live): laptop DoH REJECTED", "dzLaptop", "tcp", DOH, 443, "REFUSED")
        expect("...ordinary HTTPS still fine", "dzLaptop", "tcp", WEB, 443, "OPEN")
    finally:
        for p in procs:
            p.kill()
        for n in NS:
            sh(f"ip netns del {n}", check=False)
    print(f"\n{sum(results)}/{len(results)} checks passed")
    sys.exit(0 if all(results) else 1)


if __name__ == "__main__":
    main()
