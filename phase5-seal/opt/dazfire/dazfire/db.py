"""SQLite storage for Dazfire."""
import sqlite3

SCHEMA = """
CREATE TABLE IF NOT EXISTS devices (
    mac            TEXT PRIMARY KEY,
    ip             TEXT,
    hostname       TEXT,            -- cleaned (untrusted.clean)
    hostname_flags TEXT DEFAULT '', -- comma list from untrusted.hostname_flags
    name           TEXT,            -- chosen by the owner (0.11); NULL = use hostname
    segment        TEXT,            -- lan | iot
    first_seen     REAL,
    last_seen      REAL,
    lease_expire   REAL,
    bytes_out      INTEGER DEFAULT 0,
    bytes_in       INTEGER DEFAULT 0,
    flows          INTEGER DEFAULT 0
);
CREATE TABLE IF NOT EXISTS flows (
    id INTEGER PRIMARY KEY,
    ts REAL, community_id TEXT, mac TEXT,
    src_ip TEXT, src_port INTEGER, dst_ip TEXT, dst_port INTEGER,
    proto TEXT, service TEXT, duration REAL,
    orig_bytes INTEGER, resp_bytes INTEGER, conn_state TEXT
);
CREATE INDEX IF NOT EXISTS idx_flows_ts ON flows(ts);
CREATE INDEX IF NOT EXISTS idx_flows_cid ON flows(community_id);
CREATE TABLE IF NOT EXISTS dns (
    id INTEGER PRIMARY KEY,
    ts REAL, src_ip TEXT, query TEXT, qtype TEXT, rcode TEXT, answers TEXT
);
CREATE INDEX IF NOT EXISTS idx_dns_ts ON dns(ts);
CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY,
    ts REAL, community_id TEXT, iface TEXT,
    src_ip TEXT, src_port INTEGER, dst_ip TEXT, dst_port INTEGER, proto TEXT,
    signature_id INTEGER, signature TEXT, category TEXT, severity INTEGER, action TEXT,
    mac TEXT              -- 0.11.2: the home device involved, from the packet's own MAC when logged
);
CREATE INDEX IF NOT EXISTS idx_alerts_ts ON alerts(ts);
CREATE TABLE IF NOT EXISTS ip_history (   -- 0.11.2: which device had which address, and when
    mac TEXT, ip TEXT, first_seen REAL, last_seen REAL
);
CREATE INDEX IF NOT EXISTS idx_iph_ip ON ip_history(ip, first_seen);
CREATE INDEX IF NOT EXISTS idx_iph_mac ON ip_history(mac, first_seen);
CREATE INDEX IF NOT EXISTS idx_alerts_cid ON alerts(community_id);
CREATE TABLE IF NOT EXISTS fw_events (
    id INTEGER PRIMARY KEY,
    ts REAL, prefix TEXT, in_if TEXT, out_if TEXT, mac TEXT,
    src_ip TEXT, dst_ip TEXT, proto TEXT, dst_port INTEGER
);
CREATE INDEX IF NOT EXISTS idx_fw_ts ON fw_events(ts);
CREATE TABLE IF NOT EXISTS state (
    key TEXT PRIMARY KEY, value TEXT
);
"""


def connect_rw(path):
    conn = sqlite3.connect(path, timeout=10)
    conn.execute("PRAGMA foreign_keys=ON")
    conn.executescript(SCHEMA)
    cols = {r[1] for r in conn.execute("PRAGMA table_info(devices)")}
    if "name" not in cols:  # 0.11 upgrade
        conn.execute("ALTER TABLE devices ADD COLUMN name TEXT")
        conn.commit()
    if "mac" not in {r[1] for r in conn.execute("PRAGMA table_info(alerts)")}:  # 0.11.2 upgrade
        conn.execute("ALTER TABLE alerts ADD COLUMN mac TEXT")
        conn.commit()
    conn.execute("CREATE INDEX IF NOT EXISTS idx_alerts_mac ON alerts(mac, ts)")
    return conn


def connect_ro(path):
    """Read-only connection (used by the web process, which runs unprivileged)."""
    conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True, timeout=10)
    conn.row_factory = sqlite3.Row
    return conn


def get_state(conn, key, default=None):
    row = conn.execute("SELECT value FROM state WHERE key=?", (key,)).fetchone()
    return row[0] if row else default


def set_state(conn, key, value):
    conn.execute(
        "INSERT INTO state(key,value) VALUES(?,?) "
        "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
        (key, str(value)),
    )
