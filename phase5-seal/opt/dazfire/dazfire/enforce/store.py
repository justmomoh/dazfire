"""Enforcer state: rules and an append-only event log."""
import json
import sqlite3
import time

SCHEMA = """
CREATE TABLE IF NOT EXISTS rules (
    id INTEGER PRIMARY KEY,
    created REAL, status TEXT,           -- pending | active | rejected | removed | expired | failed
    type TEXT, params TEXT, minutes INTEGER, schedule TEXT,
    description TEXT, warnings TEXT, source TEXT, request_text TEXT,
    approved REAL, expires REAL, ended REAL, error TEXT
);
CREATE INDEX IF NOT EXISTS idx_rules_status ON rules(status);
CREATE TABLE IF NOT EXISTS device_names (
    mac TEXT PRIMARY KEY, name TEXT, updated REAL
);
CREATE TABLE IF NOT EXISTS device_forget (
    mac TEXT PRIMARY KEY, ts REAL
);
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY, ts REAL, rule_id INTEGER, event TEXT, detail TEXT
);
"""


class Store:
    def __init__(self, path):
        self.c = sqlite3.connect(path, timeout=10, check_same_thread=False)
        self.c.row_factory = sqlite3.Row
        self.c.executescript(SCHEMA)

    def event(self, rule_id, event, detail=""):
        self.c.execute("INSERT INTO events(ts, rule_id, event, detail) VALUES(?,?,?,?)",
                       (time.time(), rule_id, event, str(detail)[:500]))

    def add(self, rtype, params, minutes, sched, description, warnings, source, request_text):
        cur = self.c.execute(
            "INSERT INTO rules(created, status, type, params, minutes, schedule, description, warnings, source, "
            "request_text) VALUES(?,?,?,?,?,?,?,?,?,?)",
            (time.time(), "pending", rtype, json.dumps(params), minutes, json.dumps(sched) if sched else None,
             description, json.dumps(warnings), source, request_text))
        self.event(cur.lastrowid, "proposed", f"{source}: {description}")
        self.c.commit()
        return cur.lastrowid

    def names(self):
        return {r["mac"]: r["name"] for r in self.c.execute("SELECT mac, name FROM device_names")}

    def set_name(self, mac, name):
        if name:
            self.c.execute("INSERT INTO device_names(mac, name, updated) VALUES(?,?,?) "
                           "ON CONFLICT(mac) DO UPDATE SET name=excluded.name, updated=excluded.updated",
                           (mac, name, time.time()))
        else:
            self.c.execute("DELETE FROM device_names WHERE mac=?", (mac,))

    def forgets(self):
        self.c.execute("DELETE FROM device_forget WHERE ts < ?", (time.time() - 30 * 86400,))
        return {r["mac"]: r["ts"] for r in self.c.execute("SELECT mac, ts FROM device_forget")}

    def add_forget(self, mac, ts):
        self.c.execute("INSERT INTO device_forget(mac, ts) VALUES(?,?) "
                       "ON CONFLICT(mac) DO UPDATE SET ts=excluded.ts", (mac, ts))

    def get(self, rid):
        return self.c.execute("SELECT * FROM rules WHERE id=?", (rid,)).fetchone()

    def by_status(self, *statuses):
        q = ",".join("?" * len(statuses))
        return self.c.execute(f"SELECT * FROM rules WHERE status IN ({q}) ORDER BY id DESC", statuses).fetchall()

    def set_status(self, rid, status, event, detail="", **fields):
        sets = ", ".join(["status=?"] + [f"{k}=?" for k in fields])
        self.c.execute(f"UPDATE rules SET {sets} WHERE id=?", (status, *fields.values(), rid))
        self.event(rid, event, detail)
        self.c.commit()

    def history(self, limit=30):
        return self.c.execute("SELECT * FROM rules WHERE status NOT IN ('pending','active') "
                              "ORDER BY COALESCE(ended, created) DESC LIMIT ?", (limit,)).fetchall()

    def events(self, limit=40):
        return self.c.execute("SELECT * FROM events ORDER BY id DESC LIMIT ?", (limit,)).fetchall()

    @staticmethod
    def public(row, extra=None):
        d = {k: row[k] for k in ("id", "created", "status", "type", "minutes", "description", "source",
                                 "request_text", "approved", "expires", "ended", "error")}
        d["params"] = json.loads(row["params"] or "{}")
        d["schedule"] = json.loads(row["schedule"]) if row["schedule"] else None
        d["warnings"] = json.loads(row["warnings"] or "[]")
        d.update(extra or {})
        return d
