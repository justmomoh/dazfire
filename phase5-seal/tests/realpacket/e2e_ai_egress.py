#!/usr/bin/env python3
"""Real-packet test for 0.13 AI egress pinning (run as root; needs ip, nft, a
'dazfire-ai' user). Two network namespaces joined by a veth pair: 'dzai' plays
Dazfire (its output chain carries the exact rules from patch_nft.AI_OUTPUT), 'peer'
answers TCP on a few addresses and ports. Each check really connects, as the AI
user or as root, and records accepted or refused."""
import os
import pwd
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", ".."))
import patch_nft  # noqa: E402

LOCAL_AI, OTHER_HOME, HOME_443, PUBLIC = "10.10.10.133", "10.10.10.50", "192.168.7.7", "203.0.113.9"
results = []


def sh(cmd, ns=None, check=True, **kw):
    full = (["ip", "netns", "exec", ns] if ns else []) + cmd
    return subprocess.run(full, check=check, capture_output=True, text=True, **kw)


def check(name, ok, detail=""):
    results.append(ok)
    print(f"{'PASS' if ok else 'FAIL'}  {name}" + (f"  ({detail})" if detail and not ok else ""))


def connect(ip, port, user=None):
    """True if a TCP connection from namespace dzai succeeds."""
    code = (f"import socket; s=socket.create_connection(('{ip}', {port}), timeout=3); s.close()")
    cmd = ["ip", "netns", "exec", "dzai"]
    if user:
        cmd += ["setpriv", f"--reuid={pwd.getpwnam(user).pw_uid}", f"--regid={pwd.getpwnam(user).pw_gid}",
                "--clear-groups"]
    r = subprocess.run(cmd + ["python3", "-c", code], capture_output=True, text=True)
    return r.returncode == 0


def main():
    if os.geteuid() != 0:
        sys.exit("run as root")
    try:
        pwd.getpwnam("dazfire-ai")
    except KeyError:
        subprocess.run(["useradd", "-r", "-M", "-s", "/usr/sbin/nologin", "dazfire-ai"], check=True)
    for ns in ("dzai", "peer"):
        subprocess.run(["ip", "netns", "del", ns], capture_output=True)
        sh(["ip", "netns", "add", ns])
    try:
        sh(["ip", "link", "add", "v0", "netns", "dzai", "type", "veth", "peer", "name", "v1", "netns", "peer"])
        sh(["ip", "addr", "add", "10.10.10.1/24", "dev", "v0"], "dzai")
        for ns, dev in (("dzai", "v0"), ("peer", "v1")):
            sh(["ip", "link", "set", dev, "up"], ns)
            sh(["ip", "link", "set", "lo", "up"], ns)
        for a in (LOCAL_AI + "/24", OTHER_HOME + "/24", HOME_443 + "/32", PUBLIC + "/32"):
            sh(["ip", "addr", "add", a, "dev", "v1"], "peer")
        sh(["ip", "route", "add", "default", "dev", "v0"], "dzai")
        sh(["ip", "route", "add", "default", "dev", "v1"], "peer")
        # listeners in peer: 11434 and 22 on every address, 443 too
        listeners = []
        for port in (11434, 22, 443):
            listeners.append(subprocess.Popen(
                ["ip", "netns", "exec", "peer", "python3", "-c",
                 f"import socket,time\ns=socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)\n"
                 f"s.bind(('0.0.0.0', {port})); s.listen(50)\nwhile True:\n c,_=s.accept(); c.close()"]))
        import time
        time.sleep(0.7)
        rules = f"""table inet filter {{
{patch_nft.AI_SETS}
    chain output {{
        type filter hook output priority filter; policy accept;
{patch_nft.AI_OUTPUT}    }}
}}
"""
        with tempfile.NamedTemporaryFile("w", suffix=".nft", delete=False) as f:
            f.write(rules)
        sh(["nft", "-f", f.name], "dzai")

        def set_local(elems):
            sh(["nft", "flush", "set", "inet", "filter", "dz_ai_local"], "dzai")
            for e in elems:
                sh(["nft", "add", "element", "inet", "filter", "dz_ai_local", "{ " + e + " }"], "dzai")

        def set_cloud(ports):
            sh(["nft", "flush", "set", "inet", "filter", "dz_ai_cloud"], "dzai")
            for p in ports:
                sh(["nft", "add", "element", "inet", "filter", "dz_ai_cloud", "{ " + p + " }"], "dzai")

        print("== Local AI chosen (10.10.10.133:11434)")
        set_local([f"{LOCAL_AI} . 11434"])
        set_cloud([])
        check("AI user reaches the chosen machine and port", connect(LOCAL_AI, 11434, "dazfire-ai"))
        check("AI user refused another port on that machine (SSH)", not connect(LOCAL_AI, 22, "dazfire-ai"))
        check("AI user refused another home machine", not connect(OTHER_HOME, 11434, "dazfire-ai"))
        check("AI user refused the internet", not connect(PUBLIC, 443, "dazfire-ai"))
        check("root is not affected", connect(OTHER_HOME, 22))

        print("== Cloud AI chosen (HTTPS to public addresses)")
        set_local([])
        set_cloud(["443"])
        check("AI user reaches a public address on 443", connect(PUBLIC, 443, "dazfire-ai"))
        check("AI user refused a public address on another port", not connect(PUBLIC, 22, "dazfire-ai"))
        check("AI user refused a home address even on 443", not connect(HOME_443, 443, "dazfire-ai"))
        check("AI user refused the old local AI", not connect(LOCAL_AI, 11434, "dazfire-ai"))

        print("== The machine moved (DHCP): the enforcer re-pins")
        set_local([f"{OTHER_HOME} . 11434"])
        set_cloud([])
        check("AI user follows the machine to its new address", connect(OTHER_HOME, 11434, "dazfire-ai"))
        check("old address no longer allowed", not connect(LOCAL_AI, 11434, "dazfire-ai"))
        for p in listeners:
            p.kill()
    finally:
        for ns in ("dzai", "peer"):
            subprocess.run(["ip", "netns", "del", ns], capture_output=True)
    print(f"\n{sum(results)}/{len(results)} checks passed")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
