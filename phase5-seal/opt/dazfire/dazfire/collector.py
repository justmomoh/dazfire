"""
Dazfire collector: ingests DHCP leases, Zeek logs, Suricata alerts and
firewall drops into SQLite, and maintains the device inventory.

Runs as root (it must read root-only logs) but with no network access and a
read-only filesystem except /var/lib/dazfire (see dazfire-collector.service).
Everything it reads is treated as untrusted input.
"""
import csv
import io
import json
import logging
import os
import signal
import subprocess
import time
from datetime import datetime

from . import db
from . import names as N
from .config import Config
from .tail import FileTailer
from .untrusted import clean, hostname_flags

log = logging.getLogger("dazfire.collector")
MAX_LINE = 64 * 1024  # ignore absurdly long log lines


def _int(v):
    try:
        return int(v)
    except (TypeError, ValueError):
        return None


def _float(v):
    try:
        return float(v)
    except (TypeError, ValueError):
        return None


def _mac(v):
    v = clean(v, 17).lower()
    parts = v.split(":")
    if len(parts) == 6 and all(len(p) == 2 and all(c in "0123456789abcdef" for c in p) for p in parts):
        return v
    return None


def _json(line):
    if len(line) > MAX_LINE:
        return None
    try:
        obj = json.loads(line)
    except (ValueError, UnicodeDecodeError):
        return None
    return obj if isinstance(obj, dict) else None


def _iso_ts(s):
    """Suricata timestamp, e.g. 2026-11-08T13:46:27.123456-0500 -> epoch."""
    try:
        return datetime.strptime(s, "%Y-%m-%dT%H:%M:%S.%f%z").timestamp()
    except (TypeError, ValueError):
        return time.time()


class Collector:
    def __init__(self, cfg: Config):
        self.cfg = cfg
        self.conn = db.connect_rw(cfg.db)
        z = cfg.zeek_logs
        self.t_conn = FileTailer(self.conn, os.path.join(z, "conn.log"), "zeek_conn")
        self.t_dns = FileTailer(self.conn, os.path.join(z, "dns.log"), "zeek_dns")
        self.t_eve = FileTailer(self.conn, cfg.suricata_eve, "suricata_eve")
        self.last_retention = 0.0
        self.running = True
        # Remove any "device" that is really one of Dazfire's own interfaces
        self.conn.executemany("DELETE FROM devices WHERE mac=?", [(m,) for m in cfg.router_macs])
        self.conn.commit()

    # ---------------- helpers ----------------
    def _device_mac(self, value):
        """A MAC that can belong to a device (never one of the router's own)."""
        m = _mac(value)
        return None if (m is None or m in self.cfg.router_macs) else m

    def _seen_twice(self, table, cid, ts, extra_sql="", extra=()):
        """Traffic between LAN and IoT crosses BOTH monitored interfaces, so Zeek
        and Suricata each record it twice. Same community-id within 2 s = duplicate."""
        if not cid:
            return False
        row = self.conn.execute(
            f"SELECT 1 FROM {table} WHERE community_id=? AND ABS(ts-?)<2 {extra_sql} LIMIT 1",
            (cid, ts, *extra),
        ).fetchone()
        return row is not None

    # ---------------- devices ----------------
    def _ip_to_mac(self, ip):
        row = self.conn.execute(
            "SELECT mac FROM devices WHERE ip=? ORDER BY last_seen DESC LIMIT 1", (ip,)
        ).fetchone()
        return row[0] if row else None

    def _claim_ip(self, mac, ip):
        """This device holds this IP now, so no other device does. DHCP hands a freed
        address to the next device that asks; without this, traffic and names from
        the new device were credited to whichever old device last had the address
        (found on the real box: a new device showed up under an old device's name)."""
        if mac and ip:
            self.conn.execute("UPDATE devices SET ip=NULL WHERE ip=? AND mac!=?", (ip, mac))

    def dedupe_ips(self):
        """Clean-up for records written before 0.11: where several devices still share
        an IP, only the one seen most recently keeps it."""
        dup = self.conn.execute("SELECT ip FROM devices WHERE ip IS NOT NULL GROUP BY ip HAVING COUNT(*) > 1").fetchall()
        for (ip,) in dup:
            keep = self.conn.execute("SELECT mac FROM devices WHERE ip=? ORDER BY last_seen DESC LIMIT 1",
                                     (ip,)).fetchone()[0]
            self._claim_ip(keep, ip)

    # ---------------- owner-chosen names (0.11) ----------------
    def apply_names(self):
        path = getattr(self.cfg, "enf_names_file", "")
        try:
            mtime = os.stat(path).st_mtime if path else None
        except OSError:
            mtime = None
        if mtime != getattr(self, "_names_mtime", "unset"):
            self._names = N.read_file(path) if mtime is not None else {}
            self._forget = N.read_forget(path) if mtime is not None else {}
            self._names_mtime = mtime
        for mac, ts in self._forget.items():   # Forget device: only if not seen since
            self.conn.execute("DELETE FROM devices WHERE mac=? AND last_seen <= ?", (mac, ts))
        names = self._names
        for mac, cur in self.conn.execute("SELECT mac, name FROM devices").fetchall():
            want = names.get(mac)
            if want != cur:
                self.conn.execute("UPDATE devices SET name=? WHERE mac=?", (want, mac))

    # ---------------- groups ----------------
    def _untrusted(self):
        """MACs moved to the Untrusted group by approved rules (file written by the enforcer)."""
        path = getattr(self.cfg, "enf_groups_file", "")
        try:
            mtime = os.stat(path).st_mtime if path else None
        except OSError:
            mtime = None
        if mtime != getattr(self, "_groups_mtime", "unset"):
            macs = set()
            if mtime is not None:
                try:
                    with open(path) as f:
                        data = json.load(f)
                    macs = {m for m in (_mac(x) for x in data.get("untrusted", [])[:10000]) if m}
                except (OSError, ValueError, AttributeError):
                    log.warning("could not read %s", path)
            self._groups, self._groups_mtime = macs, mtime
        return self._groups

    def _segment(self, mac, ip):
        seg = self.cfg.segment(ip)
        if seg == "lan" and mac in self._untrusted():
            return "iot"
        return seg

    def apply_groups(self):
        """Re-label known devices when a group rule is added, removed or expires."""
        for mac, ip, seg in self.conn.execute("SELECT mac, ip, segment FROM devices WHERE ip IS NOT NULL").fetchall():
            want = self._segment(mac, ip)
            if want and want != seg:
                self.conn.execute("UPDATE devices SET segment=? WHERE mac=?", (want, mac))

    def _upsert_device(self, mac, ip, ts, hostname=None, flags=None, lease_expire=None):
        seg = self._segment(mac, ip) if ip else None
        if not mac or (ip and not seg) or mac in self.cfg.router_macs:
            return
        if ts <= getattr(self, "_forget", {}).get(mac, 0):
            return  # forgotten by the owner, and this is old news about it (e.g. a stale lease)
        if not ip and not self.conn.execute("SELECT 1 FROM devices WHERE mac=?", (mac,)).fetchone():
            return  # nothing known about it and no address: not worth a record
        self.conn.execute(
            """INSERT INTO devices(mac, ip, hostname, hostname_flags, segment,
                                   first_seen, last_seen, lease_expire)
               VALUES(?,?,?,?,?,?,?,?)
               ON CONFLICT(mac) DO UPDATE SET
                 ip=COALESCE(excluded.ip, devices.ip),
                 segment=COALESCE(excluded.segment, devices.segment),
                 hostname=COALESCE(excluded.hostname, devices.hostname),
                 hostname_flags=COALESCE(excluded.hostname_flags, devices.hostname_flags),
                 lease_expire=COALESCE(excluded.lease_expire, devices.lease_expire),
                 last_seen=MAX(devices.last_seen, excluded.last_seen)""",
            (mac, ip, hostname, flags, seg, ts, ts, lease_expire),
        )
        if ip:
            self._note_ip(mac, ip, ts)

    def _note_ip(self, mac, ip, ts):
        """Address history: one row per stretch of time a device held an address."""
        row = self.conn.execute("SELECT rowid, ip, last_seen FROM ip_history WHERE mac=? "
                                "ORDER BY first_seen DESC LIMIT 1", (mac,)).fetchone()
        if row and row[1] == ip:
            if ts > (row[2] or 0):
                self.conn.execute("UPDATE ip_history SET last_seen=? WHERE rowid=?", (ts, row[0]))
        else:
            self.conn.execute("INSERT INTO ip_history(mac, ip, first_seen, last_seen) VALUES(?,?,?,?)",
                              (mac, ip, ts, ts))

    def _alert_mac(self, r, src, dst):
        """The home device in an alert. Suricata logs each packet's MACs (capture.sh turns
        that on); the home side is the one whose IP is on a Dazfire network and whose MAC
        isn't Dazfire's own. Without logged MACs, the device holding the IP right now."""
        eth = r.get("ether") if isinstance(r.get("ether"), dict) else {}
        for ip, m in ((src, eth.get("src_mac")), (dst, eth.get("dest_mac"))):
            m = _mac(m) if isinstance(m, str) else None
            if m and self.cfg.segment(ip) and m not in self.cfg.router_macs:
                return m
        for ip in (src, dst):
            if self.cfg.segment(ip):
                found = self._ip_to_mac(ip)
                if found:
                    return found
        return None

    # ---------------- Kea DHCP leases ----------------
    def ingest_leases(self):
        """Kea memfile CSV: append-only, last row per address wins."""
        latest = {}
        for path in (self.cfg.kea_leases + ".2", self.cfg.kea_leases):
            try:
                with open(path, newline="", encoding="utf-8", errors="replace") as f:
                    data = f.read(8 * 1024 * 1024)
            except OSError:
                continue
            for row in csv.DictReader(io.StringIO(data)):
                addr = row.get("address")
                if addr:
                    latest[addr] = row
        now = time.time()
        for addr, row in sorted(latest.items(), key=lambda kv: _float(kv[1].get("expire")) or 0):
            mac = _mac(row.get("hwaddr"))
            expire = _float(row.get("expire"))
            if not mac or row.get("state") not in ("0", None):  # 0 = default/active
                continue
            raw_host = (row.get("hostname") or "").replace("&#x2c", ",")
            host = clean(raw_host, 64).rstrip(".") or None
            flags = ",".join(hostname_flags(raw_host)) if raw_host else None
            # A valid lease is not proof the device is online: a laptop unplugged a
            # minute ago keeps its 2-hour lease. Use the time the lease was last
            # granted or renewed (expire - lifetime); real traffic (Zeek) moves
            # last_seen forward for devices that are actually active. Found on the real box.
            life = _float(row.get("valid_lifetime"))
            if expire and life:
                seen = min(expire - life, now)
            else:
                seen = min(expire, now) if expire else now
            if expire and expire > now:
                self._claim_ip(mac, addr)  # current lease: this device owns the address
            elif self.conn.execute("SELECT 1 FROM devices WHERE ip=? AND mac!=?", (addr, mac)).fetchone():
                # an old, expired lease for an address someone else has now: record
                # the device but don't give it the address back
                self._upsert_device(mac, None, seen, host, flags, expire)
                continue
            self._upsert_device(mac, addr, seen, host, flags, expire)

    # ---------------- Zeek ----------------
    def ingest_zeek_conn(self):
        for line in self.t_conn.lines():
            r = _json(line)
            if not r:
                continue
            ts = _float(r.get("ts")) or time.time()
            cid = clean(r.get("community_id"), 64)
            if self._seen_twice("flows", cid, ts):
                continue
            src, dst = clean(r.get("id.orig_h"), 45), clean(r.get("id.resp_h"), 45)
            l2 = self._device_mac(r.get("orig_l2_addr"))
            mac = l2 or self._ip_to_mac(src)
            ob, rb = _int(r.get("orig_bytes")) or 0, _int(r.get("resp_bytes")) or 0
            self.conn.execute(
                """INSERT INTO flows(ts, community_id, mac, src_ip, src_port, dst_ip, dst_port,
                                     proto, service, duration, orig_bytes, resp_bytes, conn_state)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (ts, cid, mac, src, _int(r.get("id.orig_p")),
                 dst, _int(r.get("id.resp_p")), clean(r.get("proto"), 8),
                 clean(r.get("service"), 32), _float(r.get("duration")), ob, rb,
                 clean(r.get("conn_state"), 8)),
            )
            if src not in self.cfg.router_ips and self.cfg.segment(src) and mac:
                if l2:
                    self._claim_ip(mac, src)
                self._upsert_device(mac, src, ts)
                self.conn.execute(
                    "UPDATE devices SET bytes_out=bytes_out+?, bytes_in=bytes_in+?, flows=flows+1 WHERE mac=?",
                    (ob, rb, mac),
                )

    def ingest_zeek_dns(self):
        for line in self.t_dns.lines():
            r = _json(line)
            if not r or not r.get("query"):
                continue
            q = clean(r.get("query"), 255).lower().rstrip(".")
            # "ads.example.com.lan.dazfire.home": the client's resolver retrying a
            # failed (usually blocked) lookup with our search domain. Not a real query.
            if any(q.endswith(sd) and "." in q[: -len(sd)] for sd in self.cfg.search_domains):
                continue
            answers = r.get("answers") or []
            if not isinstance(answers, list):
                answers = [answers]
            self.conn.execute(
                "INSERT INTO dns(ts, src_ip, query, qtype, rcode, answers) VALUES(?,?,?,?,?,?)",
                (_float(r.get("ts")) or time.time(), clean(r.get("id.orig_h"), 45),
                 q, clean(r.get("qtype_name"), 16),
                 clean(r.get("rcode_name"), 16), clean(" ".join(map(str, answers)), 512)),
            )

    # ---------------- Suricata ----------------
    def ingest_suricata(self):
        for line in self.t_eve.lines():
            r = _json(line)
            if not r or r.get("event_type") != "alert":
                continue
            a = r.get("alert") if isinstance(r.get("alert"), dict) else {}
            ts, cid, sid = _iso_ts(r.get("timestamp")), clean(r.get("community_id"), 64), _int(a.get("signature_id"))
            if self._seen_twice("alerts", cid, ts, "AND signature_id=?", (sid,)):
                continue
            src, dst = clean(r.get("src_ip"), 45), clean(r.get("dest_ip"), 45)
            self.conn.execute(
                """INSERT INTO alerts(ts, community_id, iface, src_ip, src_port, dst_ip, dst_port,
                                      proto, signature_id, signature, category, severity, action, mac)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (ts, cid,
                 clean(r.get("in_iface"), 16), src, _int(r.get("src_port")),
                 dst, _int(r.get("dest_port")), clean(r.get("proto"), 8),
                 sid, clean(a.get("signature"), 256),
                 clean(a.get("category"), 128), _int(a.get("severity")), clean(a.get("action"), 16),
                 self._alert_mac(r, src, dst)),
            )

    # ---------------- nftables drops (kernel journal) ----------------
    def ingest_journal(self):
        cursor = db.get_state(self.conn, "journal_cursor")
        cmd = ["journalctl", "-k", "-o", "json", "--no-pager", "-g", "^dz-"]
        cmd += ["--after-cursor", cursor] if cursor else ["--since", "-1h"]
        try:
            res = subprocess.run(cmd, capture_output=True, timeout=30)
        except (OSError, subprocess.TimeoutExpired) as e:
            log.warning("journalctl failed: %s", e)
            return
        if res.returncode not in (0, 1):  # 1 = no matches
            log.warning("journalctl rc=%s %s", res.returncode, res.stderr[:200])
            if cursor:
                db.set_state(self.conn, "journal_cursor", "")
            return
        last = None
        for line in res.stdout.splitlines():
            e = _json(line)
            if not e:
                continue
            last = e.get("__CURSOR") or last
            msg = e.get("MESSAGE")
            if isinstance(msg, list):  # journald encodes non-UTF8 as byte arrays
                msg = bytes(b & 0xFF for b in msg if isinstance(b, int)).decode("utf-8", "replace")
            if not isinstance(msg, str) or not msg.startswith("dz-"):
                continue
            tokens = msg.split()
            kv = dict(t.split("=", 1) for t in tokens[1:] if "=" in t)
            raw_mac = kv.get("MAC", "")
            src_mac = self._device_mac(raw_mac[18:35]) if len(raw_mac) >= 35 else None  # dst(6) src(6) type
            ts = (_int(e.get("__REALTIME_TIMESTAMP")) or int(time.time() * 1e6)) / 1e6
            self.conn.execute(
                """INSERT INTO fw_events(ts, prefix, in_if, out_if, mac, src_ip, dst_ip, proto, dst_port)
                   VALUES(?,?,?,?,?,?,?,?,?)""",
                (ts, clean(tokens[0], 32), clean(kv.get("IN"), 16), clean(kv.get("OUT"), 16), src_mac,
                 clean(kv.get("SRC"), 45), clean(kv.get("DST"), 45), clean(kv.get("PROTO"), 8),
                 _int(kv.get("DPT"))),
            )
        if last:
            db.set_state(self.conn, "journal_cursor", last)

    # ---------------- housekeeping ----------------
    def retention(self):
        now = time.time()
        if now - self.last_retention < 3600:
            return
        r = self.cfg.retention
        for table, days in (("flows", r["flows_days"]), ("dns", r["dns_days"]),
                            ("alerts", r["alerts_days"]), ("fw_events", r["fw_days"])):
            self.conn.execute(f"DELETE FROM {table} WHERE ts < ?", (now - days * 86400,))
        keep = 2 * max(r["alerts_days"], r["fw_days"])   # long enough to explain any stored alert
        self.conn.execute("DELETE FROM ip_history WHERE last_seen < ?", (now - keep * 86400,))
        self.conn.commit()
        self.last_retention = now

    def step(self):
        for name, fn in (("leases", self.ingest_leases), ("zeek_conn", self.ingest_zeek_conn),
                         ("zeek_dns", self.ingest_zeek_dns), ("suricata", self.ingest_suricata),
                         ("groups", self.apply_groups), ("names", self.apply_names),
                         ("ips", self.dedupe_ips)):
            try:
                fn()
                self.conn.commit()
            except Exception:  # one bad source must not stop the others
                self.conn.rollback()
                log.exception("ingest %s failed", name)
        if self.cfg.journal:
            try:
                self.ingest_journal()
                self.conn.commit()
            except Exception:
                self.conn.rollback()
                log.exception("ingest journal failed")
        self.retention()

    def run(self):
        signal.signal(signal.SIGTERM, lambda *_: setattr(self, "running", False))
        log.info("collector started (db=%s)", self.cfg.db)
        while self.running:
            self.step()
            time.sleep(self.cfg.interval)
        self.conn.close()


def main():
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    os.umask(0o027)  # db readable by group 'dazfire' (dir is setgid), nobody else
    Collector(Config()).run()


if __name__ == "__main__":
    main()
