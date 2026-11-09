"""Usage (as root, on a Linux box or VM you can experiment on):
    python3 ../../patch_nft.py /path/to/phase1/nftables.conf /tmp/dazfire-phase4.nft
    sudo python3 e2e_netns.py /tmp/dazfire-phase4.nft
Builds client/router/internet network namespaces, loads the ruleset into the
router namespace and drives the real Enforcer against real nftables.
"""
"""Real-packet end-to-end test: client ns <-> Dazfire router ns <-> 'internet' ns,
patched Phase 4 ruleset, real Enforcer driving real nft."""
import os, subprocess, sys, tempfile, time, sqlite3
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "..", "opt", "dazfire"))
RULESET = sys.argv[1] if len(sys.argv) > 1 else "/tmp/dazfire-phase4.nft"
from dazfire import db
from dazfire.config import Config
from dazfire.enforce.core import Enforcer, Refused
from dazfire.enforce.appliers import Nft, UnboundRules
from dazfire.enforce.pin import make_hash

def sh(cmd, check=True):
    r = subprocess.run(cmd, shell=True, capture_output=True, text=True)
    if check and r.returncode: raise SystemExit(f"FAILED: {cmd}\n{r.stderr}")
    return r.stdout
def ns(n, cmd, check=True): return sh(f"ip netns exec {n} {cmd}", check)
def ping(dst, n=3):
    out = ns("dzC", f"ping -c {n} -i 0.2 -W 1 -q {dst}", check=False)
    import re; m = re.search(r"(\d+) received", out); return int(m.group(1)) if m else 0

for n in ("dzC", "dzR", "dzW"): sh(f"ip netns del {n}", check=False)
for n in ("dzC", "dzR", "dzW"): sh(f"ip netns add {n}")
sh("ip link add vC type veth peer name ens34"); sh("ip link add ens33 type veth peer name vW")
sh("ip link set vC netns dzC"); sh("ip link set ens34 netns dzR"); sh("ip link set ens33 netns dzR"); sh("ip link set vW netns dzW")
ns("dzC", "ip link set vC address 02:00:00:00:00:10")
ns("dzC", "ip addr add 10.10.10.100/24 dev vC"); ns("dzR", "ip addr add 10.10.10.1/24 dev ens34")
ns("dzR", "ip addr add 198.51.100.1/24 dev ens33"); ns("dzW", "ip addr add 198.51.100.2/24 dev vW")
ns("dzW", "ip addr add 93.184.215.14/32 dev lo")
for n, ifs in (("dzC", ["vC", "lo"]), ("dzR", ["ens34", "ens33", "lo"]), ("dzW", ["vW", "lo"])):
    for i in ifs: ns(n, f"ip link set {i} up")
ns("dzC", "ip route add default via 10.10.10.1"); ns("dzR", "ip route add default via 198.51.100.2")
ns("dzR", "sysctl -qw net.ipv4.ip_forward=1")
ns("dzR", f"nft -f {RULESET}")
NFT = Nft(binary=["ip", "netns", "exec", "dzR", "nft"])

tmp = tempfile.mkdtemp()
open(f"{tmp}/c.conf", "w").write(f"""[paths]
db = {tmp}/main.db
[enforcer]
state_db = {tmp}/rules.db
pin_file = {tmp}/pin
unbound_rules_file = {tmp}/rules.conf
""")
c = db.connect_rw(f"{tmp}/main.db")
c.execute("INSERT INTO devices(mac, ip, hostname, hostname_flags, segment, first_seen, last_seen) VALUES('02:00:00:00:00:10','10.10.10.100','client-01','','lan',1,1)")
c.commit(); c.close()
open(f"{tmp}/pin", "w").write(make_hash("246810"))
cfg = Config(f"{tmp}/c.conf")
enf = Enforcer(cfg, nft=NFT, unbound=UnboundRules(f"{tmp}/rules.conf", checkconf="true", restart=("true",)))

results = []
def check(name, ok, detail=""):
    results.append(ok); print(("PASS " if ok else "FAIL ") + name + (f"  [{detail}]" if detail else ""))

check("baseline: client reaches internet server", ping("93.184.215.14") == 3)
r = enf.propose({"type": "block_device_internet", "mac": "02:00:00:00:00:10"}, "manual")
check("proposal describes target deterministically", "client-01" in r["description"] and "02:00:00:00:00:10" in r["description"], r["description"][:80])
check("trusted-LAN warning shown", any("TRUSTED LAN" in w for w in r["warnings"]))
check("before approval: nothing changed", ping("93.184.215.14") == 3)
try:
    enf.approve(r["id"], "000000"); check("wrong PIN refused", False)
except Refused as e:
    check("wrong PIN refused", e.code == 403, str(e))
# long-running ping started BEFORE approval: an established flow
bg = subprocess.Popen("ip netns exec dzC ping -i 0.2 -c 25 -W 1 93.184.215.14", shell=True, stdout=subprocess.PIPE, text=True)
time.sleep(1.2)
enf.approve(r["id"], "246810")
out = bg.communicate()[0]
import re
recv = int(re.search(r"(\d+) received", out).group(1))
check("approval cuts the EXISTING connection", recv <= 8, f"{recv}/25 replies, ~6 expected before approval")
check("blocked device can't reach the internet", ping("93.184.215.14") == 0)
check("...but still reaches the router (local traffic)", ping("10.10.10.1") == 3)
check("element present in dz_noinet", "02:00:00:00:00:10" in NFT.list("dz_noinet"))
ns("dzR", f"nft -f {RULESET}")   # simulate an nftables restart (sets emptied)
check("nftables restart emptied the set", "02:00:00:00:00:10" not in NFT.list("dz_noinet"))
enf.reconcile()
check("reconcile self-heals the block", ping("93.184.215.14") == 0)
try:
    enf.remove(r["id"], "nope"); check("remove without PIN refused", False)
except Refused:
    check("remove without PIN refused", True)
enf.remove(r["id"], "246810")
check("after removal: internet restored", ping("93.184.215.14") == 3)
b = enf.propose({"type": "block_ip", "cidr": "93.184.215.14"}, "ai", "block that server")
enf.approve(b["id"], "246810")
check("block_ip: target unreachable", ping("93.184.215.14") == 0)
check("block_ip: other internet still fine", ping("198.51.100.2") == 3)
try:
    enf.propose({"type": "block_ip", "cidr": "93.184.215.0/24"}, "ai"); check("overlapping block refused", False)
except Refused as e:
    check("overlapping block refused", "overlaps" in str(e))
q = enf.propose({"type": "quarantine_device", "mac": "02:00:00:00:00:10"}, "manual")
enf.approve(q["id"], "246810")
check("quarantine: no forwarding at all", ping("198.51.100.2") == 0)
for bad, why in (({"type": "allow_all"}, "unsupported action"), ({"type": "block_ip", "cidr": "10.10.10.0/24"}, "not a public"),
                 ({"type": "block_ip", "cidr": "0.0.0.0/0"}, "too large"), ({"type": "block_domain", "domains": ["api.anthropic.com"]}, "protected"),
                 ({"type": "quarantine_device", "mac": "02:00:00:00:00:99"}, "no known device")):
    try:
        enf.propose(bad, "ai"); check(f"refused: {bad}", False)
    except Refused as e:
        check(f"refused {bad['type']} ({why})", why in str(e), str(e)[:60])
for n in ("dzC", "dzR", "dzW"): sh(f"ip netns del {n}", check=False)
print(f"\n{sum(results)}/{len(results)} checks passed")
