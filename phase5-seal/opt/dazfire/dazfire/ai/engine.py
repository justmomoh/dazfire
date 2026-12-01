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
from .provider import AnthropicProvider, OfflineProvider, ProviderError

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
    """Key comes from a systemd credential, never from config files or code."""
    cdir = os.environ.get("CREDENTIALS_DIRECTORY")
    for path in ([os.path.join(cdir, "anthropic_key")] if cdir else []) + \
                [os.environ.get("DAZFIRE_KEY_FILE", "")]:
        if path and os.path.exists(path):
            with open(path) as f:
                return f.read().strip()
    return ""


def make_provider(cfg):
    if cfg.ai_provider == "offline":
        return OfflineProvider()
    key = load_api_key()
    if not key:
        return OfflineProvider()  # degrade gracefully until a key is set
    return AnthropicProvider(key, cfg.ai_model, cfg.ai_url, cfg.ai_max_tokens, cfg.ai_timeout)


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
        return {"provider": self.provider.name, "model": getattr(self.provider, "model", ""),
                "calls_last_hour": calls_hour, "max_calls_per_hour": self.cfg.ai_max_calls_per_hour,
                "calls_today": today[0], "cost_today_usd": round(today[1], 4),
                "daily_budget_usd": self.cfg.ai_daily_budget,
                "input_tokens_today": today[2], "output_tokens_today": today[3]}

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
