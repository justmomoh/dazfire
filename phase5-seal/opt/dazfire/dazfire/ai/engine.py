"""Orchestration: evidence -> prompt -> model -> validated result + audit log."""
import json
import os
import sqlite3
import threading
import time
from contextlib import closing
from datetime import datetime

from .. import db
from . import context, safety
from .prompts import Prompt
from .provider import AnthropicProvider, OfflineProvider, OllamaProvider, OpenAICompatProvider, ProviderError

AI_SCHEMA = """
CREATE TABLE IF NOT EXISTS ai_log (
    id INTEGER PRIMARY KEY, ts REAL, task TEXT, ref TEXT, model TEXT,
    input_tokens INTEGER, output_tokens INTEGER, cost REAL, flags TEXT,
    ok INTEGER, response TEXT, error TEXT
);
CREATE INDEX IF NOT EXISTS idx_ai_ts ON ai_log(ts);
"""


class Refused(Exception):
    """Request refused before calling the model (rate limit, budget, bad input)."""

    def __init__(self, msg, code=429):
        super().__init__(msg)
        self.code = code


def load_api_key():
    """Key comes from a systemd credential, never from config files or code.
    0.12: the credential holds only the key of the AI currently chosen (ai_key);
    anthropic_key is the name older installs used."""
    cdir = os.environ.get("CREDENTIALS_DIRECTORY")
    for path in ([os.path.join(cdir, n) for n in ("ai_key", "anthropic_key")] if cdir else []) + \
                [os.environ.get("DAZFIRE_KEY_FILE", "")]:
        if path and os.path.exists(path):
            with open(path) as f:
                key = f.read().strip()
            if key:
                return key
    return ""


def device_url(cfg):
    """For a local model: a function giving the URL with {device} replaced by the
    current address of the chosen machine. Looked up on every call, from Dazfire's
    own device list (by MAC), so a new DHCP address doesn't break it. The machine's
    self-chosen hostname is never used: any device can claim any name."""
    template, mac = cfg.ai_url, cfg.ai_endpoint_mac
    if "{device}" not in template:
        return template

    def resolve():
        if not mac:
            raise ProviderError("the local AI machine isn't chosen (run: sudo dazfire-ai-setup)")
        with closing(db.connect_ro(cfg.inventory_db)) as c:
            row = c.execute("SELECT ip, segment FROM devices WHERE mac=?", (mac,)).fetchone()
        if not row or not row[0]:
            raise ProviderError(f"the local AI machine ({mac}) has no current address: is it switched on?")
        if row[1] != "lan":
            raise ProviderError(f"the local AI machine ({mac}) is not on the Trusted network; refusing to send it data")
        return template.replace("{device}", row[0])
    return resolve


def make_provider(cfg):
    if cfg.ai_provider == "offline":
        return OfflineProvider()
    if cfg.ai_provider == "ollama":
        return OllamaProvider(cfg.ai_model, device_url(cfg), cfg.ai_max_tokens, cfg.ai_timeout, cfg.ai_num_ctx)
    key = load_api_key()
    if cfg.ai_provider == "openai":
        if not key and not cfg.ai_endpoint_mac and not cfg.ai_url.startswith("http://"):
            return OfflineProvider()  # a cloud service without its key
        return OpenAICompatProvider(key, cfg.ai_model, device_url(cfg), cfg.ai_max_tokens, cfg.ai_timeout,
                                    cfg.ai_token_param, label=f"openai-compatible ({cfg.ai_preset})")
    if not key:
        return OfflineProvider()  # degrade gracefully until a key is set
    return AnthropicProvider(key, cfg.ai_model, cfg.ai_url, cfg.ai_max_tokens, cfg.ai_timeout)


def identity(cfg):
    """What a red-team pass vouches for: this provider, this model, this endpoint."""
    where = cfg.ai_endpoint_mac or cfg.ai_url
    return f"{cfg.ai_provider}|{cfg.ai_model}|{where}"


def redteam_status(cfg):
    """The last red-team result for the AI configured now: {state, passed, total, when}.
    state = passed | failed | not_run."""
    try:
        with open(cfg.ai_redteam_status_file) as f:
            s = json.load(f)
    except (OSError, ValueError):
        return {"state": "not_run"}
    if not isinstance(s, dict) or s.get("identity") != identity(cfg):
        return {"state": "not_run"}
    ok = s.get("total") and s.get("passed") == s.get("total")
    return {"state": "passed" if ok else "failed", "passed": s.get("passed"), "total": s.get("total"),
            "when": s.get("when")}


class Engine:
    def __init__(self, cfg, provider=None):
        self.cfg = cfg
        context.set_mode(getattr(cfg, "mode", "advanced"))
        self.provider = provider or make_provider(cfg)
        self.log = sqlite3.connect(cfg.ai_state_db, timeout=10, check_same_thread=False)
        self.log.executescript(AI_SCHEMA)
        # One model call at a time: keeps rate-limit/budget checks race-free
        self.lock = threading.Lock()

    # ---------- limits ----------
    def usage(self):
        with self.lock:
            return self._usage()

    def _usage(self):
        now = time.time()
        midnight = datetime.now().replace(hour=0, minute=0, second=0, microsecond=0).timestamp()
        calls_hour = self.log.execute("SELECT COUNT(*) FROM ai_log WHERE ts>?", (now - 3600,)).fetchone()[0]
        today = self.log.execute(
            "SELECT COUNT(*), COALESCE(SUM(cost),0), COALESCE(SUM(input_tokens),0), COALESCE(SUM(output_tokens),0) "
            "FROM ai_log WHERE ts>?", (midnight,)).fetchone()
        rt = redteam_status(self.cfg)
        return {"provider": self.provider.name, "model": getattr(self.provider, "model", ""),
                "preset": getattr(self.cfg, "ai_preset", ""), "redteam": rt,
                "rule_drafting": self._drafting_allowed(rt),
                "calls_last_hour": calls_hour, "max_calls_per_hour": self.cfg.ai_max_calls_per_hour,
                "calls_today": today[0], "cost_today_usd": round(today[1], 4),
                "daily_budget_usd": self.cfg.ai_daily_budget,
                "input_tokens_today": today[2], "output_tokens_today": today[3]}

    def _drafting_allowed(self, rt=None):
        if self.provider.name == "offline" or not self.cfg.ai_redteam_required:
            return True
        return (rt or redteam_status(self.cfg))["state"] == "passed"

    def _check_limits(self):
        u = self._usage()
        if u["calls_last_hour"] >= self.cfg.ai_max_calls_per_hour:
            raise Refused("AI rate limit reached (calls per hour). Try again later.")
        if u["cost_today_usd"] >= self.cfg.ai_daily_budget:
            raise Refused("Daily AI budget reached. It resets at midnight (or raise daily_budget_usd).")

    # ---------- main ----------
    def run(self, task, ref=None, question=None):
        with self.lock:
            return self._run(task, ref, question)

    def _run(self, task, ref, question):
        with closing(db.connect_ro(self.cfg.db)) as c:
            if task == "explain_alert":
                evidence, flagged = context.alert_evidence(c, int(ref))
            elif task == "explain_device":
                evidence, flagged = context.device_evidence(c, ref)
            elif task == "ask":
                evidence, flagged = context.network_evidence(c)
            elif task == "propose":
                evidence, flagged = context.devices_evidence(c)
            else:
                raise Refused("unknown task", 400)
        if evidence is None:
            raise Refused("not found", 404)
        if task == "propose" and not self._drafting_allowed():
            rt = redteam_status(self.cfg)
            why = ("hasn't been red-teamed yet" if rt["state"] == "not_run"
                   else f"failed the red-team suite ({rt.get('passed')}/{rt.get('total')})")
            raise Refused(f"Rule drafting is off: this AI ({self.cfg.ai_model}) {why}. Explanations still work, "
                          "and the Block buttons always do. To enable drafting: sudo dazfire-redteam", 409)
        self._check_limits()
        prompt = Prompt(task, evidence, question)
        started = time.time()
        try:
            comp = self.provider.complete(prompt.system, prompt.user)
        except ProviderError as e:
            self._log(task, ref, "", 0, 0, [], False, None, str(e))
            raise Refused(str(e), 502)
        if task == "propose":
            result, flags = safety.check_propose(comp.text, prompt.canary, flagged)
        else:
            result, flags = safety.check(task, comp.text, prompt.canary, flagged)
        cost = (comp.input_tokens * self.cfg.ai_price_in + comp.output_tokens * self.cfg.ai_price_out) / 1e6
        self._log(task, ref, comp.model, comp.input_tokens, comp.output_tokens, flags, result is not None,
                  result, None, cost)
        return {
            "task": task, "result": result, "flags": flags,
            "warnings": [safety.WARNINGS[f] for f in flags if f in safety.WARNINGS],
            "meta": {"model": comp.model, "provider": self.provider.name,
                     "input_tokens": comp.input_tokens, "output_tokens": comp.output_tokens,
                     "cost_usd": round(cost, 5), "seconds": round(time.time() - started, 1),
                     "evidence_had_flagged_text": flagged},
        }

    def _log(self, task, ref, model, tin, tout, flags, ok, result, error, cost=0.0):
        self.log.execute(
            "INSERT INTO ai_log(ts, task, ref, model, input_tokens, output_tokens, cost, flags, ok, response, error) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?)",
            (time.time(), task, str(ref) if ref is not None else None, model, tin, tout, cost, ",".join(flags),
             1 if ok else 0, json.dumps(result) if result else None, error))
        self.log.execute("DELETE FROM ai_log WHERE ts < ?", (time.time() - 30 * 86400,))
        self.log.commit()
