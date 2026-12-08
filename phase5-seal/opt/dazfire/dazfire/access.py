"""
Who may reach Dazfire's own dashboard and SSH (0.10). Run as root by
dazfire-admin-devices and dazfire-remote-access; stdlib only.

State: /etc/dazfire/access.json (root, 0644: MAC addresses and names, nothing secret)
  {"admin_devices": [{"mac": "...", "name": "..."}], "admin_enforced": false, "remote": false}

Rendered into /etc/dazfire/fw/access.nft, which /etc/nftables.conf includes (a
root-only directory, like the DoH list), and applied live. The firewall rules themselves are permanent and added
by patch_nft.py; this file only fills their sets:
  dz_admin       MACs allowed to reach the dashboard/SSH on the Trusted network
  dz_admin_on    holds the Trusted interface while the allowlist is enforced; empty = off
  dz_remote_if   holds tailscale0 while remote access is on; empty = off
The Management port is never affected: it is the way back in after a mistake.
"""
import ipaddress
import json
import os
import re
import sqlite3
import subprocess
import sys
import tempfile

STATE = "/etc/dazfire/access.json"
NFT_FILE = "/etc/dazfire/fw/access.nft"     # root-only directory: nftables loads it
NFT_CONF = "/etc/nftables.conf"
DB = "/var/lib/dazfire/dazfire.db"
MAC_RE = re.compile(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$")
NAME_RE = re.compile(r"[^A-Za-z0-9 ._-]")
REMOTE_IF = "tailscale0"


class AccessError(Exception):
    pass


def load(path=STATE):
    try:
        with open(path) as f:
            s = json.load(f)
    except (OSError, ValueError):
        s = {}
    devs = [d for d in s.get("admin_devices", []) if isinstance(d, dict) and MAC_RE.match(str(d.get("mac", "")))]
    return {"admin_devices": devs, "admin_enforced": bool(s.get("admin_enforced")), "remote": bool(s.get("remote"))}


def save(state, path=STATE):
    d = os.path.dirname(path)
    fd, tmp = tempfile.mkstemp(dir=d, prefix=".access-")
    with os.fdopen(fd, "w") as f:
        json.dump(state, f, indent=2)
    os.chmod(tmp, 0o644)
    os.replace(tmp, path)


def lan_if(conf=NFT_CONF):
    try:
        with open(conf) as f:
            m = re.search(r'^define LAN\s*=\s*"([a-zA-Z0-9._-]{1,15})"', f.read(), re.M)
    except OSError:
        m = None
    if not m:
        raise AccessError(f"could not read the Trusted interface (define LAN) from {conf}")
    return m.group(1)


def render(state, lan):
    """The include file: only 'add element' lines for sets the firewall already has."""
    lines = ["# Managed by dazfire-admin-devices / dazfire-remote-access. Do not edit."]
    macs = sorted({d["mac"] for d in state["admin_devices"]})
    if macs:
        lines.append(f"add element inet filter dz_admin {{ {', '.join(macs)} }}")
    if state["admin_enforced"] and macs:
        lines.append(f'add element inet filter dz_admin_on {{ "{lan}" }}')
    if state["remote"]:
        lines.append(f'add element inet filter dz_remote_if {{ "{REMOTE_IF}" }}')
    return "\n".join(lines) + "\n"


def write_file(state, path=NFT_FILE, conf=NFT_CONF):
    text = render(state, lan_if(conf))
    d = os.path.dirname(path)
    os.makedirs(d, mode=0o755, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=d, prefix=".access-")
    with os.fdopen(fd, "w") as f:
        f.write(text)
    os.chmod(tmp, 0o644)
    os.replace(tmp, path)
    return text


def apply(state, path=NFT_FILE, conf=NFT_CONF, nft="nft"):
    """Write the include file, then make the live firewall match it."""
    text = write_file(state, path, conf)
    live = ("flush set inet filter dz_admin\nflush set inet filter dz_admin_on\n"
            "flush set inet filter dz_remote_if\n" + "".join(l + "\n" for l in text.splitlines()[1:]))
    r = subprocess.run([nft, "-f", "-"], input=live, text=True, capture_output=True)
    if r.returncode:
        raise AccessError("could not update the firewall: " + r.stderr.strip()[:300] +
                          " (has Phase 5 been re-run since this update? cd dazfire-hw/phase5 && sudo ./install.sh)")


def resolve(who, db=DB):
    """A MAC, or an IP looked up in Dazfire's device list -> (mac, known name)."""
    w = (who or "").strip().lower()
    if MAC_RE.match(w):
        name = ""
        try:
            with sqlite3.connect(f"file:{db}?mode=ro", uri=True) as c:
                r = c.execute("SELECT COALESCE(name, hostname) FROM devices WHERE mac=?", (w,)).fetchone()
                name = (r[0] or "") if r else ""
        except sqlite3.Error:
            pass
        return w, name
    try:
        ip = str(ipaddress.IPv4Address(w))
    except ValueError:
        raise AccessError(f"'{who}' is neither a MAC address (aa:bb:cc:dd:ee:ff) nor an IPv4 address")
    try:
        with sqlite3.connect(f"file:{db}?mode=ro", uri=True) as c:
            r = c.execute("SELECT mac, COALESCE(name, hostname) FROM devices WHERE ip=? ORDER BY last_seen DESC LIMIT 1",
                          (ip,)).fetchone()
    except sqlite3.Error:
        r = None
    if not r:
        raise AccessError(f"no device with IP {ip} in Dazfire's device list")
    return r[0], r[1] or ""


def ssh_client_mac(db=DB):
    """MAC of the device this SSH session comes from, if it is on the home network."""
    conn = os.environ.get("SSH_CONNECTION", "").split()
    if not conn:
        return None
    try:
        return resolve(conn[0], db)[0]
    except AccessError:
        return None


def show(state):
    on = "ON" if state["admin_enforced"] and state["admin_devices"] else "off (any Trusted device)"
    print(f"Dashboard/SSH allowlist: {on}")
    for d in state["admin_devices"]:
        print(f"  {d['mac']}  {d.get('name') or ''}")
    if not state["admin_devices"]:
        print("  (no devices listed)")
    print(f"Remote access (Tailscale): {'ON' if state['remote'] else 'off'}")
    print("The Management port always works, whatever these settings say.")


def main(argv):
    if os.geteuid() != 0:
        print("Run as root.")
        return 1
    st = load()
    cmd = argv[0] if argv else "show"
    try:
        if cmd == "show":
            show(st)
            return 0
        if cmd == "render-file":       # installer: write the include before the ruleset loads
            write_file(st)
            return 0
        if cmd == "add":
            if len(argv) < 2:
                raise AccessError("usage: dazfire-admin-devices add <mac|ip> [name]")
            mac, known = resolve(argv[1])
            name = NAME_RE.sub("", " ".join(argv[2:]) or known)[:40]
            st["admin_devices"] = [d for d in st["admin_devices"] if d["mac"] != mac] + [{"mac": mac, "name": name}]
            print(f"Added {mac} {name}")
        elif cmd == "remove":
            if len(argv) < 2:
                raise AccessError("usage: dazfire-admin-devices remove <mac|ip>")
            mac = resolve(argv[1])[0]
            st["admin_devices"] = [d for d in st["admin_devices"] if d["mac"] != mac]
            print(f"Removed {mac}")
        elif cmd == "on":
            if not st["admin_devices"]:
                raise AccessError("add at least one device first: dazfire-admin-devices add <mac|ip> [name]")
            me = ssh_client_mac()
            if me and me not in {d["mac"] for d in st["admin_devices"]} and "--force" not in argv:
                raise AccessError(f"this SSH session comes from {me}, which isn't on the list: turning the "
                                  "allowlist on would lock it out. Add it first, or use --force (the "
                                  "Management port still works).")
            st["admin_enforced"] = True
            print("Allowlist ON: only the listed devices can open the dashboard or SSH from the Trusted network.")
        elif cmd == "off":
            st["admin_enforced"] = False
            print("Allowlist off: any Trusted device can open the login page again.")
        elif cmd in ("remote-on", "remote-off"):
            st["remote"] = cmd == "remote-on"
        else:
            raise AccessError(f"unknown command '{cmd}'")
        if st["admin_enforced"] and not st["admin_devices"]:
            st["admin_enforced"] = False
            print("The list is empty, so the allowlist is off.")
        apply(st)
        save(st)
        return 0
    except AccessError as e:
        print(f"ERROR: {e}")
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
