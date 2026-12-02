"""Real-packet test for Phase 5 (DoH/DoT bypass protection).

Usage (as root, on a Linux box or VM you can experiment on, never the live firewall):
    python3 ../../patch_nft.py /path/to/phase1/nftables.conf /tmp/dazfire-phase5.nft
    sudo python3 e2e_doh.py /tmp/dazfire-phase5.nft

Namespaces: dzL (LAN client), dzI (IoT client), dzR (Dazfire router running the
patched ruleset), dzW ("internet": 9.9.9.9 = a known DoH resolver, 93.184.215.14 =
an ordinary server). TCP and UDP listeners on 443 and 853 at both addresses.
The real Updater fills dz_doh_v4 through real nft.
"""
import os
import re
import subprocess
import sys
import tempfile
import time
import types

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "..", "opt", "dazfire"))
from dazfire import doh  # noqa: E402

RULESET = sys.argv[1] if len(sys.argv) > 1 else "/tmp/dazfire-phase5.nft"
NS = ("dzL", "dzI", "dzR", "dzW")
DOH_IP, WEB_IP = "9.9.9.9", "93.184.215.14"


def sh(cmd, check=True):
    r = subprocess.run(cmd, shell=True, capture_output=True, text=True)
    if check and r.returncode:
        raise SystemExit(f"FAILED: {cmd}\n{r.stderr}")
    return r.stdout


def ns(n, cmd, check=True):
    return sh(f"ip netns exec {n} {cmd}", check)


CLIENT = r'''
import socket, sys, time
proto, ip, port = sys.argv[1], sys.argv[2], int(sys.argv[3])
t = time.time()
try:
    if proto == "tcp":
        s = socket.create_connection((ip, port), timeout=3); s.sendall(b"hi"); d = s.recv(16)
    else:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(3); s.connect((ip, port))
        s.send(b"hi"); d = s.recv(16)
    print("OPEN" if d == b"hi" else "ODD", round(time.time() - t, 2))
except ConnectionRefusedError:
    print("REFUSED", round(time.time() - t, 2))
except (socket.timeout, TimeoutError):
    print("TIMEOUT", round(time.time() - t, 2))
except OSError as e:
    print("ERR", e.errno, round(time.time() - t, 2))
'''

SERVER = r'''
import socket, threading
def tcp(ip, port):
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind((ip, port)); s.listen(50)
    while True:
        c, _ = s.accept()
        def h(c=c):
            try:
                while True:
                    d = c.recv(16)
                    if not d: break
                    c.sendall(d)
            except OSError: pass
        threading.Thread(target=h, daemon=True).start()
def udp(ip, port):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind((ip, port))
    while True:
        d, a = s.recvfrom(64); s.sendto(d, a)
for ip in ("9.9.9.9", "93.184.215.14"):
    for p in (443, 853):
        threading.Thread(target=tcp, args=(ip, p), daemon=True).start()
        threading.Thread(target=udp, args=(ip, p), daemon=True).start()
threading.Event().wait()
'''


def probe(n, proto, ip, port):
    return ns(n, f"python3 -c '{CLIENT}' {proto} {ip} {port}").split()[0]


def setup(ruleset_path):
    for n in NS:
        sh(f"ip netns del {n}", check=False)
    for n in NS:
        sh(f"ip netns add {n}")
    for a, b in (("vL", "ens34"), ("vI", "ens35"), ("ens33", "vW")):
        sh(f"ip link add {a} type veth peer name {b}")
    for dev, n in (("vL", "dzL"), ("vI", "dzI"), ("ens34", "dzR"), ("ens35", "dzR"), ("ens33", "dzR"), ("vW", "dzW")):
        sh(f"ip link set {dev} netns {n}")
    ns("dzL", "ip addr add 10.10.10.100/24 dev vL"); ns("dzI", "ip addr add 10.10.30.100/24 dev vI")
    ns("dzR", "ip addr add 10.10.10.1/24 dev ens34"); ns("dzR", "ip addr add 10.10.30.1/24 dev ens35")
    ns("dzR", "ip addr add 198.51.100.1/24 dev ens33"); ns("dzW", "ip addr add 198.51.100.2/24 dev vW")
    for ip in (DOH_IP, WEB_IP):
        ns("dzW", f"ip addr add {ip}/32 dev lo")
    for n, ifs in (("dzL", ["vL", "lo"]), ("dzI", ["vI", "lo"]), ("dzR", ["ens33", "ens34", "ens35", "lo"]), ("dzW", ["vW", "lo"])):
        for i in ifs:
            ns(n, f"ip link set {i} up")
    ns("dzL", "ip route add default via 10.10.10.1"); ns("dzI", "ip route add default via 10.10.30.1")
    ns("dzR", "ip route add default via 198.51.100.2"); ns("dzR", "sysctl -qw net.ipv4.ip_forward=1")
    ns("dzW", "ip route add 10.10.0.0/16 via 198.51.100.1")
    ns("dzR", f"nft -f {ruleset_path}")
    srv = subprocess.Popen(["ip", "netns", "exec", "dzW", "python3", "-c", SERVER])
    time.sleep(0.8)
    return srv


def main():
    if os.geteuid() != 0:
        raise SystemExit("run as root")
    tmp = tempfile.mkdtemp()
    inc = os.path.join(tmp, "doh-v4.nft")
    open(inc, "w").write("# empty until the first update\n")
    rs = os.path.join(tmp, "ruleset.nft")
    text = open(RULESET).read()
    if 'include "/etc/dazfire/doh/doh-v4.nft"' not in text:
        raise SystemExit("ruleset is not Phase 5 patched (run patch_nft.py first)")
    acc = os.path.join(tmp, "access.nft")
    open(acc, "w").write("# allowlist off, remote off\n")
    open(rs, "w").write(text.replace("/etc/dazfire/doh/doh-v4.nft", inc).replace("/etc/dazfire/fw/access.nft", acc))
    srv = setup(rs)

    cfg = types.SimpleNamespace(doh_ip_sources=["list"], doh_domain_sources=[], doh_block_relay=False,
                                doh_max_ips=20000, doh_max_domains=50000, doh_min_keep_ratio=0.5,
                                doh_state_dir=tmp, doh_unbound_file=os.path.join(tmp, "doh.conf"),
                                doh_lan_policy="log")
    extra = []

    def updater():
        return doh.Updater(cfg, fetch=lambda u: "".join(f"{x}\n" for x in extra), resolve=lambda h: set(),
                           nft=("ip", "netns", "exec", "dzR", "nft"), nftables_conf=rs,
                           checkconf=("true",), restart_unbound=("true",))

    results = []

    def check(name, ok, detail=""):
        results.append(ok)
        print(("PASS " if ok else "FAIL ") + name + (f"  [{detail}]" if detail else ""))

    try:
        check("baseline (empty list): IoT reaches 9.9.9.9:443", probe("dzI", "tcp", DOH_IP, 443) == "OPEN")
        ns("dzR", "nft add element inet filter dz_block_v4 { 203.0.113.77 }")  # a Phase 4 approved block
        ok = updater().update()
        check("updater applied the list through real nft", ok)
        elems = ns("dzR", "nft list set inet filter dz_doh_v4")
        check("dz_doh_v4 contains seed resolvers", DOH_IP in elems and "8.8.8.8" in elems)

        r = probe("dzI", "tcp", DOH_IP, 443)
        check("IoT -> DoH resolver TCP 443 rejected", r == "REFUSED", r)
        r = probe("dzI", "udp", DOH_IP, 443)
        check("IoT -> DoH resolver UDP 443 (DoH over HTTP/3) rejected", r == "REFUSED", r)
        r = probe("dzI", "tcp", WEB_IP, 443)
        check("IoT -> ordinary HTTPS server still works", r == "OPEN", r)
        r = probe("dzI", "tcp", WEB_IP, 853)
        check("IoT -> DoT (TCP 853) to ANY server rejected", r == "REFUSED", r)
        r = probe("dzI", "udp", WEB_IP, 853)
        check("IoT -> DoQ (UDP 853) to any server rejected", r == "REFUSED", r)
        t = float(ns("dzI", f"python3 -c '{CLIENT}' tcp {DOH_IP} 443").split()[1])
        check("rejection is immediate (client falls back fast)", t < 0.5, f"{t}s")

        r = probe("dzL", "tcp", DOH_IP, 443)
        check("LAN (policy log) -> DoH resolver allowed", r == "OPEN", r)
        cnt = ns("dzR", "nft list chain inet filter forward")
        check("LAN watch-only (log) rule is loaded", 'log prefix "dz-doh-seen "' in cnt)

        ns("dzR", "sh -c 'printf \"flush set inet filter dz_doh_block_if\\nflush set inet filter dz_doh_watch_if\\n"
                  "add element inet filter dz_doh_block_if { \\\"ens35\\\", \\\"ens34\\\" }\\n\" | nft -f -'")
        r = probe("dzL", "tcp", DOH_IP, 443)
        check("live switch to LAN policy block: LAN DoH rejected", r == "REFUSED", r)
        check("live switch did not flush Phase 4 blocks",
              "203.0.113.77" in ns("dzR", "nft list set inet filter dz_block_v4"))
        ns("dzR", "sh -c 'printf \"flush set inet filter dz_doh_block_if\\n"
                  "add element inet filter dz_doh_block_if { \\\"ens35\\\" }\\n"
                  "add element inet filter dz_doh_watch_if { \\\"ens34\\\" }\\n\" | nft -f -'")
        check("switch back to log: LAN DoH allowed again", probe("dzL", "tcp", DOH_IP, 443) == "OPEN")

        ns("dzR", f"nft -f {rs}")  # what `systemctl restart nftables` does
        check("after full ruleset reload the list is restored from the include file",
              DOH_IP in ns("dzR", "nft list set inet filter dz_doh_v4"))
        check("after reload IoT DoH still rejected", probe("dzI", "tcp", DOH_IP, 443) == "REFUSED")

        # an open connection to a server that becomes listed is cut by the next update
        hold = subprocess.Popen(["ip", "netns", "exec", "dzI", "python3", "-c", r'''
import socket, time
s = socket.create_connection(("93.184.215.14", 443), timeout=3); s.sendall(b"a"); s.recv(4)
print("connected", flush=True); time.sleep(2)
try:
    s.sendall(b"b"); d = s.recv(4); print("ALIVE" if d else "CLOSED")
except OSError as e:
    print("CUT", e.errno)
'''], stdout=subprocess.PIPE, text=True)
        time.sleep(0.7)
        extra.append(WEB_IP)
        ns("dzR", "nft add element inet filter dz_block_v4 { 203.0.113.78 }")
        updater().update()
        out = hold.communicate(timeout=10)[0]
        check("established connection cut when its server is added to the list", "CUT" in out or "CLOSED" in out,
              out.strip().replace("\n", " / "))
        check("live list update did not touch Phase 4 sets",
              "203.0.113.78" in ns("dzR", "nft list set inet filter dz_block_v4"))
        extra.clear()
        updater().update(force=True)
        check("removing it from the list restores normal HTTPS", probe("dzI", "tcp", WEB_IP, 443) == "OPEN")

        # hostile list content never reaches nft
        extra.extend(["1.2.3.4 } ; flush ruleset", "0.0.0.0/0", "10.0.0.0/8", "104.16.248.249"])
        updater().update(force=True)
        elems = ns("dzR", "nft list set inet filter dz_doh_v4")
        check("hostile/unsafe list entries were not applied",
              "0.0.0.0" not in elems and "10.0.0.0" not in elems and "104.16.248.249" not in elems
              and DOH_IP in elems)
        cnt = re.findall(r"counter packets (\d+)", ns("dzR", "nft list chain inet filter forward"))
        check("ruleset still intact afterwards", len(cnt) >= 6)
    finally:
        srv.kill()
        for n in NS:
            sh(f"ip netns del {n}", check=False)
    print(f"\n{sum(results)}/{len(results)} checks passed")
    sys.exit(0 if all(results) else 1)


if __name__ == "__main__":
    main()
