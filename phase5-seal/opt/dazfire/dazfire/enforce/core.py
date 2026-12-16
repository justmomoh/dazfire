"""
Enforcer logic. A rule's life: proposed -> (approved with PIN) -> active ->
(removed with PIN | expired) ; or proposed -> rejected / proposal expired.

The firewall state is RECONCILED from the approved rules every few seconds,
so it self-heals (e.g. after an nftables restart empties the sets) and
expiry/schedules don't depend on one-shot timers.
"""
import json
import logging
import os
import tempfile
import threading
import time
from contextlib import closing

from .. import db
from .. import names as N
from ..untrusted import clean
from . import rules as R
from .appliers import SETS, ApplyError, Nft, SuricataThreshold, UnboundRules
from .pin import PinGuard
from .store import Store

log = logging.getLogger("dazfire.enforcer")


class Refused(Exception):
    def __init__(self, msg, code=400):
        super().__init__(msg)
        self.code = code


class Enforcer:
    def __init__(self, cfg, nft=None, unbound=None, store=None, pin=None, suricata=None):
        self.cfg = cfg
        self.store = store or Store(cfg.enf_state_db)
        self.nft = nft or Nft()
        self.unbound = unbound or UnboundRules(cfg.enf_unbound_file)
        self.suricata = suricata or SuricataThreshold(getattr(cfg, "enf_threshold_file", "/etc/suricata/dazfire/threshold.config"))
        self.pin = pin or PinGuard(cfg.enf_pin_file)
        self.lock = threading.RLock()
        self.last_reconcile, self.last_error = 0.0, ""
        self._groups_written = None
        self._names_written = None
        from .ai_admin import AiAdmin
        self.ai = AiAdmin(self, systemctl=getattr(self, "_systemctl", ("systemctl",)))

    # ---------------- proposals ----------------
    def propose(self, intent, source, request_text=""):
        if source not in ("ai", "manual"):
            raise Refused("bad source")
        with self.lock:
            if len(self.store.by_status("pending")) >= self.cfg.enf_max_pending:
                raise Refused("too many pending proposals; approve or reject some first", 429)
            active_cidrs = [p["params"]["cidr"] for p in self._rows("pending", "active")
                            if p["type"] == "block_ip"]
            if isinstance(intent, dict) and intent.get("type") == "tune_alert":
                for p in self._rows("pending", "active"):
                    if p["type"] != "tune_alert" or p["params"]["sid"] != intent.get("sid"):
                        continue
                    same_dev = (p["params"].get("device") or {}).get("mac") == (intent.get("mac") or None) or \
                        (not p["params"].get("device") and not intent.get("mac"))
                    if p["params"]["action"] == "limit" and intent.get("action") == "limit":
                        raise Refused("this alert is already limited (or waiting for approval)", 409)
                    if same_dev and p["params"]["action"] == intent.get("action"):
                        raise Refused("this alert is already tuned that way for that device", 409)
            with closing(db.connect_ro(self.cfg.db)) as c:
                try:
                    params, minutes, sched, warnings = R.validate(c, intent, self.cfg, active_cidrs)
                except R.Invalid as e:
                    self.store.event(None, "proposal_refused", f"{source}: {e}")
                    self.store.c.commit()
                    raise Refused(str(e), 422)
            desc = R.describe(intent["type"], params, minutes, sched)
            rid = self.store.add(intent["type"], params, minutes, sched, desc, warnings, source,
                                 clean(request_text, 500))
            return self.store.public(self.store.get(rid))

    # ---------------- device names (0.11) ----------------
    def rename(self, mac, name, pin):
        """Give a device a name of the owner's choosing (empty = back to its own name).
        Not a firewall change, but names appear in rules, alerts and AI answers, so
        it needs the approval PIN like everything else that changes Dazfire."""
        if not isinstance(mac, str) or not R.MAC_RE.match(mac.lower()):
            raise Refused("not a valid MAC address")
        mac = mac.lower()
        try:
            new = N.validate(name)
        except N.BadName as e:
            raise Refused(str(e))
        with self.lock:
            with closing(db.connect_ro(self.cfg.db)) as c:
                row = c.execute("SELECT hostname FROM devices WHERE mac=?", (mac,)).fetchone()
            if not row:
                raise Refused(f"no known device with MAC {mac}", 404)
            ok, msg = self.pin.verify(pin)
            if not ok:
                self.store.event(None, "rename_refused", f"{mac}: {msg}")
                self.store.c.commit()
                raise Refused(msg, 403)
            old = self.store.names().get(mac, "")
            if new:
                for other, n in self.store.names().items():
                    if other != mac and n.casefold() == new.casefold():
                        raise Refused(f'Another device ({other}) is already called "{n}". Pick a different '
                                      "name, so rules and Ask Dazfire always know which device you mean.", 409)
            self.store.set_name(mac, new)
            self.store.event(None, "device_renamed",
                             f'{mac}: "{old or row[0] or "(none)"}" -> "{new or "(its own name)"}"')
            self.store.c.commit()
            try:
                self._write_names()
            except OSError as e:
                log.error("names file: %s", e)
            return {"mac": mac, "name": new}

    FORGET_MIN_OFFLINE = 3600   # seconds; an online device would just reappear

    def forget(self, mac, pin):
        """Drop an old device from the list (0.11.1). Its alerts, blocks and history stay;
        if it comes back it appears as a new device. Needs the PIN."""
        if not isinstance(mac, str) or not R.MAC_RE.match(mac.lower()):
            raise Refused("not a valid MAC address")
        mac = mac.lower()
        with self.lock:
            with closing(db.connect_ro(self.cfg.db)) as c:
                row = c.execute("SELECT last_seen FROM devices WHERE mac=?", (mac,)).fetchone()
            if not row:
                raise Refused(f"no known device with MAC {mac}", 404)
            if (row[0] or 0) > time.time() - self.FORGET_MIN_OFFLINE:
                raise Refused("This device was seen in the last hour, so it would simply reappear. "
                              "Forget is for devices that are gone.", 409)
            for r in self._rows("pending", "active"):
                if (r["params"].get("device") or {}).get("mac") == mac:
                    raise Refused(f"Rule #{r['id']} applies to this device. Remove that rule first.", 409)
            ok, msg = self.pin.verify(pin)
            if not ok:
                self.store.event(None, "forget_refused", f"{mac}: {msg}")
                self.store.c.commit()
                raise Refused(msg, 403)
            self.store.add_forget(mac, time.time())
            self.store.set_name(mac, "")
            self.store.event(None, "device_forgotten", mac)
            self.store.c.commit()
            try:
                self._write_names()
            except OSError as e:
                log.error("names file: %s", e)
            return {"mac": mac, "forgotten": True}

    def _write_names(self):
        path = getattr(self.cfg, "enf_names_file", "")
        if not path:
            return
        data = {"names": dict(sorted(self.store.names().items())),
                "forget": dict(sorted(self.store.forgets().items()))}
        if data == self._names_written and os.path.exists(path):
            return
        fd, tmp = tempfile.mkstemp(prefix=".names-", dir=os.path.dirname(path))
        with os.fdopen(fd, "w") as f:
            json.dump(data, f)
        os.chmod(tmp, 0o640)
        os.replace(tmp, path)
        self._names_written = data

    def _rows(self, *statuses):
        return [self.store.public(r) for r in self.store.by_status(*statuses)]

    def _pending(self, rid):
        row = self.store.get(rid) if isinstance(rid, int) else None
        if not row:
            raise Refused("no such rule", 404)
        return row

    def approve(self, rid, pin):
        with self.lock:
            row = self._pending(rid)
            if row["status"] != "pending":
                raise Refused(f"rule is {row['status']}, not pending", 409)
            ok, msg = self.pin.verify(pin)
            if not ok:
                self.store.event(rid, "approve_denied", msg)
                self.store.c.commit()
                raise Refused(msg, 403)
            if len(self.store.by_status("active")) >= self.cfg.enf_max_active:
                raise Refused("too many active rules", 429)
            now = time.time()
            expires = now + row["minutes"] * 60 if row["minutes"] else None
            self.store.set_status(rid, "active", "approved", "PIN verified", approved=now, expires=expires)
            self.reconcile()
            return self.store.public(self.store.get(rid))

    def reject(self, rid):
        with self.lock:
            row = self._pending(rid)
            if row["status"] != "pending":
                raise Refused(f"rule is {row['status']}, not pending", 409)
            self.store.set_status(rid, "rejected", "rejected", "", ended=time.time())
            return {"ok": True}

    def remove(self, rid, pin):
        with self.lock:
            row = self._pending(rid)
            if row["status"] != "active":
                raise Refused(f"rule is {row['status']}, not active", 409)
            ok, msg = self.pin.verify(pin)  # relaxing security needs the human too
            if not ok:
                self.store.event(rid, "remove_denied", msg)
                self.store.c.commit()
                raise Refused(msg, 403)
            self.store.set_status(rid, "removed", "removed", "PIN verified", ended=time.time())
            self.reconcile()
            return {"ok": True}

    # ---------------- reconcile ----------------
    def desired(self, now=None):
        now_t = time.time()
        want = {s: set() for s in SETS}
        domains, live, tunes = set(), {}, []
        for r in self._rows("active"):
            on = (not r["expires"] or r["expires"] > now_t) and R.schedule_active(r["schedule"], now)
            live[r["id"]] = on
            if not on:
                continue
            if r["type"] == "block_domain":
                domains.update(r["params"]["domains"])
            elif r["type"] == "tune_alert":
                tunes.append(r["params"])
            elif r["type"] == "block_ip":
                want["dz_block_v4"].add(r["params"]["cidr"])
            else:
                want[R.NFT_SET[r["type"]]].add(r["params"]["device"]["mac"])
        self._tunes = tunes
        return want, domains, live

    def reconcile(self):
        with self.lock:
            now = time.time()
            for r in self.store.by_status("active"):
                if r["expires"] and r["expires"] <= now:
                    self.store.set_status(r["id"], "expired", "expired", "duration ended", ended=now)
            for r in self.store.by_status("pending"):
                if r["created"] + self.cfg.enf_pending_ttl <= now:
                    self.store.set_status(r["id"], "expired", "proposal_expired", "not approved in time", ended=now)
            want, domains, _ = self.desired()
            errors = []
            for set_name, elems in want.items():
                try:
                    added, removed = self.nft.sync(set_name, elems)
                    for e in added:
                        self.store.event(None, "nft_add", f"{set_name} {e}")
                    for e in removed:
                        self.store.event(None, "nft_remove", f"{set_name} {e}")
                except (ApplyError, OSError, ValueError) as e:
                    errors.append(f"{set_name}: {e}")
            try:
                if self.suricata.sync(getattr(self, "_tunes", [])):
                    self.store.event(None, "ids_tuning_applied", f"{len(self._tunes)} tuning rule(s)")
            except (OSError, ValueError) as e:
                errors.append(f"ids tuning: {e}")
            try:
                self._write_groups(want.get("dz_untrusted", set()))
            except OSError as e:
                errors.append(f"groups file: {e}")
            try:
                self._write_names()
            except OSError as e:
                errors.append(f"names file: {e}")
            try:   # 0.13: the AI service may reach only the AI you chose
                for set_name, elems in self.ai.egress().items():
                    self.nft.sync(set_name, elems)
            except Exception as e:  # noqa: BLE001
                errors.append(f"AI egress: {e}")
            try:
                if self.unbound.sync(domains):
                    self.store.event(None, "dns_rules_applied", ", ".join(sorted(domains)) or "(none)")
            except (ApplyError, OSError) as e:
                errors.append(f"dns: {e}")
            if errors:
                msg = "; ".join(errors)
                if msg != self.last_error:
                    self.store.event(None, "apply_failed", msg)
                    log.error("reconcile: %s", msg)
            self.last_error = "; ".join(errors)
            self.last_reconcile = time.time()
            self.store.c.commit()

    def _write_groups(self, macs):
        """Tell the collector (an unprivileged process) which devices are Untrusted.
        Only MAC addresses, derived from approved rules; written atomically."""
        path = getattr(self.cfg, "enf_groups_file", "")
        if not path:
            return
        data = sorted(macs)
        if data == self._groups_written and os.path.exists(path):
            return
        d = os.path.dirname(path)
        fd, tmp = tempfile.mkstemp(prefix=".untrusted-", dir=d)
        with os.fdopen(fd, "w") as f:
            json.dump({"untrusted": data}, f)
        os.chmod(tmp, 0o640)
        os.replace(tmp, path)
        self._groups_written = data

    def loop(self, stop):
        while not stop.is_set():
            try:
                self.reconcile()
            except Exception:
                log.exception("reconcile crashed")
            stop.wait(self.cfg.enf_interval)

    # ---------------- views ----------------
    def overview(self):
        with self.lock:
            _, _, live = self.desired()
            active = [self.store.public(r, {"enforcing_now": live.get(r["id"], False)})
                      for r in self.store.by_status("active")]
            return {
                "pin_set": self.pin.is_set(),
                "pending": self._rows("pending"),
                "active": active,
                "history": [self.store.public(r) for r in self.store.history()],
                "events": [dict(e) for e in self.store.events()],
                "last_reconcile": self.last_reconcile,
                "last_error": self.last_error,
            }
