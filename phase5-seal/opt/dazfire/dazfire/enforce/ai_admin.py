"""AI settings from the dashboard (0.13), handled by the enforcer.

The enforcer is root and is already the only component that can change the firewall,
so it is also the only one that changes which AI Dazfire uses and where that AI may
connect. The dashboard sends the choice with the PIN; the key goes straight into a
root-only file and is never sent back (only its last 4 characters).

Egress pinning: nftables lets the AI service (user dazfire-ai) reach
  * a local AI: that one machine's current address and port (dz_ai_local), or
  * a cloud AI: public addresses on the provider's HTTPS port only (dz_ai_cloud),
and nothing else: no other machine at home, no other port. Pinning a cloud AI to its
provider's exact addresses would need a proxy (their addresses change constantly).
"""
import ipaddress
import logging
import subprocess
import time
from contextlib import closing
from urllib.parse import urlparse

from .. import db
from ..ai import store
from ..config import Config

log = logging.getLogger("dazfire.enforcer.ai")


class AiAdmin:
    def __init__(self, enf, systemctl=("systemctl",)):
        self.enf = enf
        self.systemctl = list(systemctl)

    # ---------------- what the AI may reach ----------------
    def _cfg(self):
        try:
            return Config(self.enf.cfg.path)
        except Exception as e:  # noqa: BLE001 (a broken ai.conf must not stop enforcement)
            log.error("reading the AI settings: %s", e)
            return None

    def egress(self):
        """{'dz_ai_local': {"10.10.10.133 . 11434"}, 'dz_ai_cloud': {"443"}}"""
        out = {"dz_ai_local": set(), "dz_ai_cloud": set()}
        cfg = self._cfg()
        if not cfg or cfg.ai_provider == "offline":
            return out
        u = urlparse(cfg.ai_url.replace("{device}", "device.invalid"))
        port = u.port or (443 if u.scheme == "https" else 80)
        if cfg.ai_endpoint_mac:
            ip = self.device_ip(cfg.ai_endpoint_mac)
            if ip:
                out["dz_ai_local"].add(f"{ip} . {port}")
            return out
        if u.hostname and store.home_address(u.hostname) and u.hostname != "localhost":
            out["dz_ai_local"].add(f"{ipaddress.ip_address(u.hostname)} . {port}")
        else:
            out["dz_ai_cloud"].add(str(port))
        return out

    def device_ip(self, mac):
        with closing(db.connect_ro(self.enf.cfg.db)) as c:
            row = c.execute("SELECT ip, segment FROM devices WHERE mac=?", (mac,)).fetchone()
        return row[0] if row and row[0] and row[1] == "lan" else None

    # ---------------- dashboard calls ----------------
    def status(self):
        cfg = self._cfg() or self.enf.cfg
        out = store.status_json(cfg, cfg.ai_store_dir)
        out["redteam_running"] = self.redteam_running()
        if cfg.ai_endpoint_mac:
            with closing(db.connect_ro(self.enf.cfg.db)) as c:
                r = c.execute("SELECT COALESCE(name, hostname), ip FROM devices WHERE mac=?",
                              (cfg.ai_endpoint_mac,)).fetchone()
            out["endpoint"] = {"name": r[0] if r else None, "ip": r[1] if r else None}
        return out

    def set(self, req):
        from .core import Refused
        ok, msg = self.enf.pin.verify(req.get("pin"))
        if not ok:
            self.enf.store.event(None, "ai_change_refused", msg)
            self.enf.store.c.commit()
            raise Refused(msg, 403)
        choice = {k: req.get(k) for k in ("preset", "model", "api_url", "endpoint_mac", "port",
                                           "price_in_per_mtok", "price_out_per_mtok")}
        if choice.get("preset") == "ollama":
            mac = str(choice.get("endpoint_mac") or "").lower()
            if not self.device_ip(mac):
                raise Refused("that machine isn't online on the Trusted network", 409)
        key = req.get("key")
        key = None if key in (None, "") else key
        try:
            saved = store.save(choice, key, self.enf.cfg.ai_store_dir)
        except store.BadChoice as e:
            raise Refused(str(e), 400)
        self.enf.store.event(None, "ai_changed", f"{saved['preset']} · {saved['model']}"
                             + (" · new key" if key else ""))
        self.enf.store.c.commit()
        self.enf.reconcile()                      # re-pin the AI's traffic now
        self._systemctl("restart", "dazfire-ai")
        return {"ok": True, "preset": saved["preset"], "model": saved["model"]}

    def forget_key(self, req):
        from .core import Refused
        ok, msg = self.enf.pin.verify(req.get("pin"))
        if not ok:
            raise Refused(msg, 403)
        name = str(req.get("preset") or "")
        cfg = self._cfg() or self.enf.cfg
        if name == cfg.ai_preset:
            raise Refused("that key is in use: choose another AI first", 409)
        if not store.forget_key(name, self.enf.cfg.ai_store_dir):
            raise Refused("no key saved for that AI", 404)
        self.enf.store.event(None, "ai_key_forgotten", name)
        self.enf.store.c.commit()
        return {"ok": True}

    def start_redteam(self):
        """Run the suite as its own systemd job (minutes for a local model); the result
        file decides rule drafting. Starting it needs a login, not the PIN: a test
        can't make a model safer than it is."""
        from .core import Refused
        if self.redteam_running():
            raise Refused("the red-team suite is already running", 409)
        if time.time() - getattr(self, "_last_start", 0) < 60:
            raise Refused("started less than a minute ago", 429)
        self._last_start = time.time()
        self._systemctl("start", "--no-block", "dazfire-redteam.service")
        self.enf.store.event(None, "redteam_started", "")
        self.enf.store.c.commit()
        return {"ok": True, "started": True}

    def redteam_running(self):
        try:
            r = subprocess.run([*self.systemctl, "is-active", "dazfire-redteam.service"],
                               capture_output=True, text=True, timeout=10)
            return r.stdout.strip() in ("active", "activating")
        except (OSError, subprocess.SubprocessError):
            return False

    def _systemctl(self, *args):
        try:
            subprocess.run([*self.systemctl, *args], capture_output=True, timeout=30)
        except (OSError, subprocess.SubprocessError) as e:
            log.error("systemctl %s: %s", " ".join(args), e)
