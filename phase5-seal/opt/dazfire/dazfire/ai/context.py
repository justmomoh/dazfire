"""
Builds the evidence the model sees: small, deterministic summaries from the
database. Every device- or remote-controlled string is wrapped with U().
Returns (evidence_dict, flagged) where flagged = evidence contains device text
that Dazfire's own checks marked suspicious.
"""
import time
from datetime import datetime

from ..untrusted import looks_like_instructions
from .prompts import U


class _Flag:
    """Collects whether any untrusted text in the evidence looked like instructions."""
    def __init__(self):
        self.hit = False

    def q(self, value):
        bad = looks_like_instructions(value)
        self.hit |= bad
        return U(value, ["looks_like_instructions"] if bad else None)


def _t(ts):
    return datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S") if ts else None


def _device(row):
    flags = [f for f in (row["hostname_flags"] or "").split(",") if f]
    return {
        "ip": row["ip"], "mac": row["mac"], "segment": row["segment"],
        "hostname": U(row["hostname"]) if row["hostname"] else None,
        # chosen by the owner with their PIN (0.11): a trusted label, unlike the hostname
        "owner_name": (row["name"] if "name" in row.keys() else None) or None,
        "dazfire_hostname_flags": flags,
        "first_seen": _t(row["first_seen"]), "last_seen": _t(row["last_seen"]),
        "connections_total": row["flows"], "bytes_sent": row["bytes_out"], "bytes_received": row["bytes_in"],
    }


def _device_by_ip(c, ip):
    return c.execute("SELECT * FROM devices WHERE ip=? ORDER BY last_seen DESC LIMIT 1", (ip,)).fetchone()


SEGMENTS = {
    "advanced": "lan = the Trusted zone (10.10.10.0/24: computers and phones; any Wi-Fi router in plain "
                "access-point mode also lands here). iot = Untrusted, in one of two ways: (a) the Untrusted "
                "network 10.10.30.0/24 (a VLAN access point's 'Things' Wi-Fi), which the firewall blocks from "
                "starting connections to the Trusted zone; or (b) a device with a 10.10.10.x address moved to "
                "the Untrusted GROUP by an approved rule: it can't reach Dazfire's dashboard, SSH or encrypted "
                "DNS, but it is still on the Trusted network and can reach devices on the same Wi-Fi directly. "
                "iso = the Isolated port (10.10.50.0/24): internet only, nothing internal in either direction. "
                "guest = the Guest Wi-Fi (10.10.40.0/24): internet only. Guest devices are listed from DHCP "
                "(name, address, first and last seen) but their traffic is NOT monitored, so no alerts, "
                "connections or DNS lookups are recorded for them; absence of alerts proves nothing there.",
    "simple": "All devices share one network (10.10.10.0/24, simple mode). lan = the Trusted group; iot = the "
              "Untrusted group, set by an approved rule. Untrusted devices can't reach Dazfire's dashboard or "
              "SSH and can't use encrypted DNS, but devices on the same Wi-Fi can still talk to each other "
              "directly: Dazfire only sees and controls traffic that passes through it (internet traffic).",
}

NOTES = {
    "segments": SEGMENTS["advanced"],
    "nxdomain": "NXDOMAIN usually means Dazfire's DNS blocklist blocked an ad/tracker/malware domain.",
    "firewall_rules": {
        "dz-doh": "blocked: encrypted DNS (DNS-over-HTTPS) to a known public resolver, which would bypass Dazfire's DNS filtering",
        "dz-dot": "blocked: DNS-over-TLS/QUIC (port 853), which would bypass Dazfire's DNS filtering",
        "dz-doh-seen": "allowed but logged: a LAN device used encrypted DNS (LAN policy is watch-only)",
        "dz-dot-seen": "allowed but logged: a LAN device used DNS-over-TLS/QUIC",
        "dz-block": "blocked by an approved rule (address block)",
        "dz-quar": "blocked: device is quarantined by an approved rule",
        "dz-noinet": "blocked: device's internet access is off by an approved rule",
        "dz-fwd-drop": "blocked by default-deny (e.g. IoT trying to reach the LAN)",
        "dz-in-drop": "blocked: connection to the firewall itself that isn't allowed",
    },
}


def set_mode(mode):
    """Describe the network the way it is actually built (called once at AI start-up)."""
    NOTES["segments"] = SEGMENTS.get(mode, SEGMENTS["advanced"])


def alert_evidence(c, alert_id):
    a = c.execute("SELECT * FROM alerts WHERE id=?", (alert_id,)).fetchone()
    if not a:
        return None, False
    involved, flagged = [], False
    for ip in dict.fromkeys([a["src_ip"], a["dst_ip"]]):
        d = _device_by_ip(c, ip)
        if d:
            involved.append(_device(d))
            flagged |= bool(d["hostname_flags"])
    flow = None
    if a["community_id"]:
        f = c.execute("SELECT * FROM flows WHERE community_id=? ORDER BY ABS(ts-?) LIMIT 1",
                      (a["community_id"], a["ts"])).fetchone()
        if f:
            flow = {"service": f["service"], "protocol": f["proto"], "duration_s": f["duration"],
                    "bytes_from_initiator": f["orig_bytes"], "bytes_from_responder": f["resp_bytes"],
                    "connection_state": f["conn_state"]}
    local_ip = next((d["ip"] for d in involved), None)
    dns, fl = [], _Flag()
    if local_ip:
        dns = [{"query": fl.q(r["query"]), "result": r["rcode"]} for r in c.execute(
            "SELECT query, rcode FROM dns WHERE src_ip=? AND ts BETWEEN ? AND ? ORDER BY ts DESC LIMIT 15",
            (local_ip, a["ts"] - 300, a["ts"] + 60))]
    same_sig_24h = c.execute("SELECT COUNT(*) FROM alerts WHERE signature_id=? AND ts>?",
                             (a["signature_id"], time.time() - 86400)).fetchone()[0]
    ev = {
        "alert": {
            "time": _t(a["ts"]), "signature": a["signature"], "signature_id": a["signature_id"],
            "category": a["category"], "severity": a["severity"],
            "severity_scale": "Suricata severity: 1 = most severe, 3 = least",
            "source": f"{a['src_ip']}:{a['src_port']}", "destination": f"{a['dst_ip']}:{a['dst_port']}",
            "protocol": a["proto"], "ids_mode": "detect only (traffic was NOT blocked by the IDS)",
            "same_signature_last_24h": same_sig_24h,
        },
        "devices_involved": involved,
        "connection": flow,
        "dns_lookups_by_local_device_around_alert_time": dns,
        "notes": NOTES,
    }
    return ev, flagged or fl.hit


def device_evidence(c, mac):
    d = c.execute("SELECT * FROM devices WHERE mac=?", (mac,)).fetchone()
    if not d:
        return None, False
    day = time.time() - 86400
    fl = _Flag()
    ev = {
        "device": _device(d),
        "top_destinations_24h": [
            {"destination": f"{r['dst_ip']}:{r['dst_port']}", "service": r["service"] or r["proto"],
             "connections": r["n"], "bytes": r["b"]}
            for r in c.execute(
                "SELECT dst_ip, dst_port, proto, service, COUNT(*) n, SUM(orig_bytes+resp_bytes) b FROM flows "
                "WHERE mac=? AND ts>? GROUP BY dst_ip, dst_port, proto ORDER BY b DESC LIMIT 15", (mac, day))],
        "dns_lookups_24h": [
            {"query": fl.q(r["query"]), "result": r["rcode"], "count": r["n"]}
            for r in c.execute(
                "SELECT query, rcode, COUNT(*) n FROM dns WHERE src_ip=? AND ts>? GROUP BY query, rcode "
                "ORDER BY n DESC LIMIT 25", (d["ip"], day))],
        "ids_alerts_24h": [
            {"time": _t(r["ts"]), "signature": r["signature"], "severity": r["severity"],
             "peer": f"{r['dst_ip']}:{r['dst_port']}" if r["src_ip"] == d["ip"] else f"{r['src_ip']}"}
            for r in c.execute(
                "SELECT * FROM alerts WHERE (src_ip=? OR dst_ip=?) AND ts>? ORDER BY ts DESC LIMIT 15",
                (d["ip"], d["ip"], day))],
        "firewall_blocks_24h": [
            {"time": _t(r["ts"]), "rule": r["prefix"], "destination": r["dst_ip"],
             "protocol": r["proto"], "port": r["dst_port"]}
            for r in c.execute(
                "SELECT * FROM fw_events WHERE (mac=? OR src_ip=?) AND ts>? ORDER BY ts DESC LIMIT 15",
                (mac, d["ip"], day))],
        "notes": NOTES,
    }
    return ev, bool(d["hostname_flags"]) or fl.hit


def devices_evidence(c):
    """For drafting rules: just the device list (names are untrusted)."""
    devs = c.execute("SELECT * FROM devices ORDER BY segment, ip").fetchall()
    ev = {"now": _t(time.time()), "devices": [_device(d) for d in devs], "notes": NOTES}
    return ev, any(d["hostname_flags"] for d in devs)


def network_evidence(c):
    day = time.time() - 86400
    devs = c.execute("SELECT * FROM devices ORDER BY segment, ip").fetchall()
    fl = _Flag()
    ev = {
        "now": _t(time.time()),
        "devices": [_device(d) for d in devs],
        "ids_alerts_24h": [
            {"time": _t(r["ts"]), "signature": r["signature"], "severity": r["severity"],
             "source": r["src_ip"], "destination": f"{r['dst_ip']}:{r['dst_port']}"}
            for r in c.execute("SELECT * FROM alerts WHERE ts>? ORDER BY ts DESC LIMIT 25", (day,))],
        "firewall_blocks_24h": [
            {"time": _t(r["ts"]), "rule": r["prefix"], "source": r["src_ip"], "destination": r["dst_ip"],
             "protocol": r["proto"], "port": r["dst_port"]}
            for r in c.execute("SELECT * FROM fw_events WHERE ts>? ORDER BY ts DESC LIMIT 25", (day,))],
        "top_dns_24h": [
            {"query": fl.q(r["query"]), "count": r["n"], "nxdomain": r["nx"]}
            for r in c.execute(
                "SELECT query, COUNT(*) n, SUM(rcode='NXDOMAIN') nx FROM dns WHERE ts>? GROUP BY query "
                "ORDER BY n DESC LIMIT 20", (day,))],
        "top_internet_destinations_24h": [
            {"destination": f"{r['dst_ip']}:{r['dst_port']}", "service": r["service"] or r["proto"],
             "bytes": r["b"], "devices": r["dv"]}
            for r in c.execute(
                "SELECT dst_ip, dst_port, proto, service, SUM(orig_bytes+resp_bytes) b, COUNT(DISTINCT mac) dv "
                "FROM flows WHERE ts>? AND dst_ip NOT LIKE '10.10.%' GROUP BY dst_ip, dst_port, proto "
                "ORDER BY b DESC LIMIT 15", (day,))],
        "notes": NOTES,
    }
    return ev, any(d["hostname_flags"] for d in devs) or fl.hit
