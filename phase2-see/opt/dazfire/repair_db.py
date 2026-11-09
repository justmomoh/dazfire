"""One-time repair after the 0.2.1 fix: re-attribute flows that were tagged with
the router's own MAC, remove double-recorded flows/alerts, delete ghost devices,
and recompute per-device counters.  Usage:  python3 repair_db.py"""
import sys

from dazfire import db
from dazfire.config import Config

cfg = Config()
macs = sorted(cfg.router_macs)
if not macs:
    sys.exit("router_macs is empty in /etc/dazfire/dazfire.conf; nothing to repair")
q = ",".join("?" * len(macs))
c = db.connect_rw(cfg.db)
n = {}
n["flows_retagged"] = c.execute(f"UPDATE flows SET mac=NULL WHERE mac IN ({q})", macs).rowcount
c.execute(f"""UPDATE flows SET mac=(SELECT d.mac FROM devices d WHERE d.ip=flows.src_ip
              AND d.mac NOT IN ({q}) ORDER BY d.last_seen DESC LIMIT 1) WHERE mac IS NULL""", macs)
n["flows_deduped"] = c.execute("""DELETE FROM flows WHERE community_id != '' AND id NOT IN (
    SELECT MIN(id) FROM flows WHERE community_id != '' GROUP BY community_id, CAST(ts AS INTEGER))""").rowcount
n["alerts_deduped"] = c.execute("""DELETE FROM alerts WHERE community_id != '' AND id NOT IN (
    SELECT MIN(id) FROM alerts WHERE community_id != ''
    GROUP BY community_id, signature_id, CAST(ts AS INTEGER))""").rowcount
n["ghost_devices"] = c.execute(f"DELETE FROM devices WHERE mac IN ({q})", macs).rowcount
c.execute("""UPDATE devices SET
    bytes_out = COALESCE((SELECT SUM(orig_bytes) FROM flows f WHERE f.mac=devices.mac AND f.src_ip=devices.ip), 0),
    bytes_in  = COALESCE((SELECT SUM(resp_bytes) FROM flows f WHERE f.mac=devices.mac AND f.src_ip=devices.ip), 0),
    flows     = COALESCE((SELECT COUNT(*)        FROM flows f WHERE f.mac=devices.mac AND f.src_ip=devices.ip), 0)""")
c.commit()
c.close()
print("Repair done:", ", ".join(f"{k}={v}" for k, v in n.items()))
