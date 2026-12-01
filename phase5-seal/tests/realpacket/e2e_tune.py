"""Alert tuning, end to end with the real Suricata engine (0.8).

Usage (needs suricata installed; no root needed):
    python3 e2e_tune.py

Writes a pcap of real ICMP packets from two devices, renders a threshold file
with Dazfire's own SuricataThreshold, runs Suricata over the pcap, and counts
the alerts that come out. Proves that:
  * "Suppress for this device" silences one device and not the other
  * "Limit" leaves one alert per device per hour
  * an untuned rule is untouched
"""
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "..", "opt", "dazfire"))
from dazfire.enforce.appliers import SuricataThreshold  # noqa: E402

A, B, DST = "10.10.10.102", "10.10.10.103", "8.8.8.8"
results = []


def check(name, ok, detail=""):
    results.append(ok)
    print(("PASS " if ok else "FAIL ") + name + (f"  [{detail}]" if detail else ""))


def csum(b):
    if len(b) % 2:
        b += b"\0"
    s = sum(struct.unpack(f"!{len(b) // 2}H", b))
    s = (s >> 16) + (s & 0xFFFF)
    return (~(s + (s >> 16))) & 0xFFFF


def icmp_packet(src, dst, seq):
    icmp = struct.pack("!BBHHH", 8, 0, 0, 0x1234, seq) + b"dazfire-test-payload"
    icmp = icmp[:2] + struct.pack("!H", csum(icmp)) + icmp[4:]
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(icmp), seq, 0, 64, 1, 0,
                     bytes(map(int, src.split("."))), bytes(map(int, dst.split("."))))
    ip = ip[:10] + struct.pack("!H", csum(ip)) + ip[12:]
    eth = b"\x02\x00\x00\x00\x00\x02" + b"\x02\x00\x00\x00\x00\x01" + b"\x08\x00"
    return eth + ip + icmp


def main():
    if not shutil.which("suricata"):
        raise SystemExit("suricata not installed")
    d = tempfile.mkdtemp()
    with open(f"{d}/t.pcap", "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        t = 1_780_000_000
        for i in range(6):
            for src in (A, B):
                p = icmp_packet(src, DST, i * 2 + (src == B))
                t += 1
                f.write(struct.pack("<IIII", t, 0, len(p), len(p)) + p)
    with open(f"{d}/r.rules", "w") as f:
        f.write('alert icmp any any -> any any (msg:"ET INFO dazfire test suppress"; itype:8; sid:2016149; rev:1;)\n'
                'alert icmp any any -> any any (msg:"ET INFO dazfire test limit"; itype:8; sid:2033078; rev:1;)\n'
                'alert icmp any any -> any any (msg:"ET INFO dazfire test untouched"; itype:8; sid:2031071; rev:1;)\n')
    tunes = [{"sid": 2016149, "action": "suppress", "device": {"ip": A}, "track": "by_src"},
             {"sid": 2033078, "action": "limit", "device": {"ip": A}, "track": "by_src"}]
    with open(f"{d}/threshold.config", "w") as f:
        f.write(SuricataThreshold.render(tunes))
    with open(f"{d}/inc.yaml", "w") as f:
        f.write(f"%YAML 1.1\n---\nthreshold-file: {d}/threshold.config\n")
    cfg = next(p for p in ("/etc/suricata/suricata.yaml",) if os.path.exists(p))
    r = subprocess.run(["suricata", "-c", cfg, "--include", f"{d}/inc.yaml", "-S", f"{d}/r.rules",
                        "-r", f"{d}/t.pcap", "-l", d, "-k", "none"], capture_output=True, text=True)
    if r.returncode:
        raise SystemExit("suricata failed:\n" + r.stderr[-2000:])
    alerts = []
    with open(f"{d}/eve.json") as f:
        for line in f:
            e = json.loads(line)
            if e.get("event_type") == "alert":
                alerts.append((e["alert"]["signature_id"], e["src_ip"]))
    n = lambda sid, src: sum(1 for a in alerts if a == (sid, src))
    check("Suppress for one device: that device's alerts are gone", n(2016149, A) == 0, f"{n(2016149, A)} alerts")
    check("...the same rule still alerts for the other device", n(2016149, B) == 6, f"{n(2016149, B)} alerts")
    check("Limit: one alert per device instead of six", n(2033078, A) == 1 and n(2033078, B) == 1,
          f"A={n(2033078, A)} B={n(2033078, B)}")
    check("An untuned rule is untouched", n(2031071, A) == 6 and n(2031071, B) == 6,
          f"A={n(2031071, A)} B={n(2031071, B)}")
    print(f"\n{sum(results)}/{len(results)} checks passed")
    sys.exit(0 if all(results) else 1)


if __name__ == "__main__":
    main()
