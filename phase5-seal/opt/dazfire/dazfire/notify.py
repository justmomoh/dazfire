"""
Dazfire notifications (0.9): tell the owner's phone about what matters, via ntfy.

  python3 -m dazfire.notify            run the service loop
  python3 -m dazfire.notify --test     send one test notification now
  python3 -m dazfire.notify --once     check once and send (testing)

Events: new_device, approval (a rule waits for the PIN), ids (high-severity IDS
alert), doh (an always-blocked device tried encrypted DNS), health (a Dazfire
service stopped, or came back; and Dazfire itself restarted, with roughly how
long it was down).

Design:
  * Read-only. This service can't change anything: it reads Dazfire's database,
    asks the enforcer for pending rules, and sends short messages out.
  * Messages leave the network through the ntfy server. [notify] detail = minimal
    sends no names or addresses at all. Device-supplied names (attacker-controlled)
    are reduced to safe characters and labelled before they go into a message.
  * Grouped (one message for several new devices), rate-limited (max_per_hour),
    and held during quiet hours except for urgent ones (IDS severity 1, health).
  * If the internet is down, messages wait and are retried for 24 hours.
  * The first run starts from "now": no flood of old history.
"""
import json
import logging
import os
import re
import subprocess
import sys
import time
import urllib.request
from contextlib import closing

from . import db
from .config import Config

log = logging.getLogger("dazfire.notify")
ZONES = {"lan": "Trusted", "iot": "Untrusted", "iso": "Isolated", "guest": "Guest"}
SERVICES = ("nftables", "unbound", "kea-dhcp4-server", "suricata", "zeek",
            "dazfire-collector", "dazfire-enforcer", "dazfire-ai", "dazfire-web")
MAX_AGE = 24 * 3600
SAFE_NAME = re.compile(r"[^A-Za-z0-9._-]")
OWN_NAME = re.compile(r"[^\w .,'’&()+#\-]")   # owner names: validated already, spaces allowed
SAFE_TEXT = re.compile(r"[^\x20-\x7e]")


def safe_name(s, own=None):
    """own = the owner's name for the device (0.11), preferred over its hostname."""
    o = OWN_NAME.sub("", own or "").strip()[:40]
    if o:
        return f'"{o}"'
    s = SAFE_NAME.sub("", s or "")[:32]
    return f'"{s}" (device-supplied name)' if s else "unnamed device"


def safe_text(s, n=120):
    return SAFE_TEXT.sub("", s or "")[:n]


def in_quiet(spec, now=None):
    """spec like '22:00-07:00' (may cross midnight). Empty = never quiet."""
    m = re.fullmatch(r"\s*(\d{1,2}):(\d{2})\s*-\s*(\d{1,2}):(\d{2})\s*", spec or "")
    if not m:
        return False
    t = time.localtime(now if now is not None else time.time())
    cur = t.tm_hour * 60 + t.tm_min
    a = int(m.group(1)) * 60 + int(m.group(2))
    b = int(m.group(3)) * 60 + int(m.group(4))
    return (a <= cur < b) if a <= b else (cur >= a or cur < b)


class Notifier:
    def __init__(self, cfg, send=None, clock=time.time, services=None, pending=None, boot=None):
        self.cfg = cfg
        self._boot = boot or _boot_info
        self.clock = clock
        self._send = send or self._ntfy
        self._services = services or self._systemd_states
        self._pending = pending or self._enforcer_pending
        self.state_path = os.path.join(cfg.notify_state_dir, "state.json")
        self.state = self._load()

    # ---------------- state ----------------
    def _load(self):
        try:
            with open(self.state_path) as f:
                s = json.load(f)
            assert isinstance(s, dict)
            return s
        except (OSError, ValueError, AssertionError):
            return {}

    def _save(self):
        tmp = self.state_path + ".new"
        with open(tmp, "w") as f:
            json.dump(self.state, f)
        os.replace(tmp, self.state_path)

    def _init_cursors(self, c):
        now = self.clock()
        s = self.state
        if "device_ts" not in s:
            s["device_ts"] = now
            s["alert_id"] = c.execute("SELECT COALESCE(MAX(id), 0) FROM alerts").fetchone()[0]
            s["fw_ts"] = now
            s["pending_seen"] = [r["id"] for r in (self._pending() or [])]
            s["down"] = {}
            s["queue"] = []
            s["sent"] = []

    # ---------------- gathering ----------------
    def gather(self):
        ev, now, min_sev = [], self.clock(), self.cfg.notify_ids_min_severity
        on = self.cfg.notify_events
        minimal = self.cfg.notify_detail == "minimal"
        with closing(db.connect_ro(self.cfg.db)) as c:
            self._init_cursors(c)
            s = self.state
            if "new_device" in on:
                rows = c.execute("SELECT mac, ip, hostname, name, segment, first_seen FROM devices WHERE first_seen > ? "
                                 "ORDER BY first_seen", (s["device_ts"],)).fetchall()
                for r in rows:
                    if r["segment"] == "guest":
                        continue   # visitors come and go: listed on the dashboard, no phone alert
                    zone = ZONES.get(r["segment"], "home")
                    ev.append({"kind": "new_device", "ts": now, "urgent": False, "priority": 3,
                               "line": f"New device on the {zone} network" if minimal else
                               f"{safe_name(r['hostname'], r['name'])} at {r['ip'] or 'no address'} ({zone})"})
                if rows:
                    s["device_ts"] = max(r["first_seen"] for r in rows)
            if "ids" in on:
                rows = c.execute("SELECT id, signature, severity, src_ip, dst_ip FROM alerts WHERE id > ? "
                                 "ORDER BY id LIMIT 500", (s["alert_id"],)).fetchall()
                for r in rows:
                    if r["severity"] is not None and r["severity"] <= min_sev:
                        dev = r["src_ip"] if self.cfg.segment(r["src_ip"]) else r["dst_ip"]
                        ev.append({"kind": "ids", "ts": now, "urgent": r["severity"] == 1, "priority": 4,
                                   "line": f"Severity {r['severity']} IDS alert" if minimal else
                                   f"{safe_text(r['signature'])} ({dev})"})
                if rows:
                    s["alert_id"] = rows[-1]["id"]
            if "doh" in on:
                rows = c.execute("SELECT src_ip, COUNT(*) AS n, MAX(ts) AS t FROM fw_events WHERE ts > ? "
                                 "AND prefix IN ('dz-doh','dz-dot') GROUP BY src_ip", (s["fw_ts"],)).fetchall()
                for r in rows:
                    ev.append({"kind": "doh", "ts": now, "urgent": False, "priority": 3,
                               "line": "A restricted device tried encrypted DNS (blocked)" if minimal else
                               f"{r['src_ip']} tried encrypted DNS {r['n']}x (blocked)"})
                if rows:
                    s["fw_ts"] = max(r["t"] for r in rows)
        if "approval" in on:
            pend = self._pending()
            if pend is not None:
                seen = set(self.state.get("pending_seen", []))
                for r in pend:
                    if r["id"] not in seen:
                        ev.append({"kind": "approval", "ts": now, "urgent": False, "priority": 4,
                                   "line": "A firewall rule is waiting for your approval" if minimal else
                                   safe_text(r.get("description"), 160)})
                self.state["pending_seen"] = [r["id"] for r in pend]
        if "health" in on:
            boot_id, booted_at = self._boot()
            last_alive = self.state.get("alive")
            if boot_id and self.state.get("boot_id") not in (None, boot_id):
                when = time.strftime("%H:%M", time.localtime(booted_at))
                line = f"Dazfire restarted at {when} and is protecting the network again"
                if last_alive and booted_at > last_alive:
                    mins = int((booted_at - last_alive) // 60)
                    line += (f" (down for about {mins} min)" if mins >= 1 else "")
                ev.append({"kind": "health", "ts": now, "urgent": True, "priority": 4, "line": line})
            if boot_id:
                self.state["boot_id"] = boot_id
            down = self.state.setdefault("down", {})
            for svc, st in self._services().items():
                n = down.get(svc, 0)
                if st != "active":
                    down[svc] = n + 1
                    if down[svc] == 2:          # two checks in a row: not a restart blip
                        ev.append({"kind": "health", "ts": now, "urgent": True, "priority": 5,
                                   "line": f"{svc} is {st}"})
                else:
                    if n >= 2:
                        ev.append({"kind": "health", "ts": now, "urgent": False, "priority": 2,
                                   "line": f"{svc} is running again"})
                    down.pop(svc, None)
        return ev

    # ---------------- grouping and sending ----------------
    TITLES = {"new_device": ("New device", "{n} new devices"),
              "approval": ("Rule waiting for approval", "{n} rules waiting for approval"),
              "ids": ("High-severity IDS alert", "{n} high-severity IDS alerts"),
              "doh": ("Encrypted-DNS bypass blocked", "Encrypted-DNS bypass blocked ({n})"),
              "health": ("Dazfire health", "Dazfire health ({n})")}

    def compose(self, events):
        msgs = []
        for kind in ("health", "ids", "approval", "new_device", "doh"):
            group = [e for e in events if e["kind"] == kind]
            if not group:
                continue
            one, many = self.TITLES[kind]
            lines = [e["line"] for e in group]
            body = "\n".join(lines[:6]) + (f"\n...and {len(lines) - 6} more" if len(lines) > 6 else "")
            msgs.append({"kind": kind, "title": one if len(group) == 1 else many.format(n=len(group)), "message": body,
                         "priority": max(e["priority"] for e in group),
                         "tags": ["warning"] if kind in ("ids", "health") else ["shield"]})
        return msgs

    def cycle(self):
        now = self.clock()
        queue = [e for e in self.state.get("queue", []) if now - e["ts"] < MAX_AGE] + self.gather()
        quiet = in_quiet(self.cfg.notify_quiet_hours, now)
        ready = [e for e in queue if e["urgent"] or not quiet]
        held = [e for e in queue if e not in ready]
        sent = [t for t in self.state.get("sent", []) if now - t < 3600]
        done = set()
        for m in self.compose(ready):
            if len(sent) >= self.cfg.notify_max_per_hour:
                break                          # over the hourly limit: the rest waits, grouped
            try:
                self._send({k: v for k, v in m.items() if k != "kind"})
            except Exception as e:             # network down, ntfy unreachable...
                log.warning("notification not sent (will retry): %s", e)
                break
            sent.append(now)
            done.add(m["kind"])
        left = [e for e in ready if e["kind"] not in done]
        self.state["queue"] = held + left
        self.state["sent"] = sent
        self.state["alive"] = now                # last moment Dazfire was known to be up
        self._save()

    # ---------------- outside world ----------------
    def _ntfy(self, m):
        topic = _read(self.cfg.notify_topic_file)
        if not topic or not re.fullmatch(r"[A-Za-z0-9_-]{8,64}", topic):
            raise RuntimeError("no valid ntfy topic (run: sudo dazfire-notify-setup)")
        body = {"topic": topic, "title": m["title"], "message": m["message"], "priority": m["priority"],
                "tags": m.get("tags", [])}
        if self.cfg.notify_click_url:
            body["click"] = self.cfg.notify_click_url
        req = urllib.request.Request(self.cfg.notify_server.rstrip("/"), data=json.dumps(body).encode(),
                                     headers={"Content-Type": "application/json"}, method="POST")
        token = _read(self.cfg.notify_token_file)
        if token:
            req.add_header("Authorization", "Bearer " + token)
        with urllib.request.urlopen(req, timeout=15) as r:
            if r.status >= 300:
                raise RuntimeError(f"ntfy HTTP {r.status}")

    def _systemd_states(self):
        out = {}
        for svc in SERVICES:
            try:
                st = subprocess.run(["systemctl", "is-active", svc], capture_output=True, text=True,
                                    timeout=10).stdout.strip() or "unknown"
            except (OSError, subprocess.TimeoutExpired):
                st = "unknown"
            if st in ("inactive", "unknown") and svc in ("zeek",):   # optional component
                rc = subprocess.run(["systemctl", "is-enabled", svc], capture_output=True, text=True).returncode
                if rc != 0:
                    continue
            out[svc] = st
        return out

    def _enforcer_pending(self):
        from .web import enf_call
        code, ov = enf_call(self.cfg, "GET", "/rules")
        return ov.get("pending", []) if code == 200 else None


def _boot_info():
    """(boot id, boot time): the id changes on every boot of the machine."""
    try:
        with open("/proc/sys/kernel/random/boot_id") as f:
            bid = f.read().strip()
        with open("/proc/uptime") as f:
            up = float(f.read().split()[0])
        return bid, time.time() - up
    except (OSError, ValueError):
        return None, None


def _read(path):
    try:
        with open(path) as f:
            return f.read().strip()
    except OSError:
        return ""


def main(argv):
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    cfg = Config()
    n = Notifier(cfg)
    if "--test" in argv:
        n._send({"title": "Dazfire notifications work", "priority": 3, "tags": ["white_check_mark"],
                 "message": "This phone will hear about new devices, rules waiting for approval, "
                            "high-severity alerts and Dazfire health."})
        print("Test notification sent.")
        return 0
    if "--once" in argv:
        n.cycle()
        return 0
    if not cfg.notify_enabled:
        log.info("notifications are off ([notify] enabled = no); run sudo dazfire-notify-setup")
    while True:
        if cfg.notify_enabled:
            try:
                n.cycle()
            except Exception:
                log.exception("notify cycle failed")
        time.sleep(cfg.notify_interval)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
