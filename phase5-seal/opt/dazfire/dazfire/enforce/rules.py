"""
Rule validation, deterministic descriptions and schedules.

This is the trust anchor of Phase 4. Whatever proposes a rule (the AI, a
dashboard button, a compromised web process), the proposal is re-validated
here, and the text the human approves is GENERATED HERE from validated data,
never taken from the AI. The vocabulary is restrict-only: there is no intent
that allows, unblocks or opens anything. Relaxing a rule = a human removing it.
"""
import ipaddress
import re
from datetime import datetime, timedelta

TYPES = ("quarantine_device", "block_device_internet", "untrust_device", "block_domain", "block_ip", "tune_alert")
DEVICE_TYPES = ("quarantine_device", "block_device_internet", "untrust_device")
DAYS = ("mon", "tue", "wed", "thu", "fri", "sat", "sun")
MAC_RE = re.compile(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$")
HHMM_RE = re.compile(r"^([01]\d|2[0-3]):([0-5]\d)$")
LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
MAX_MINUTES = 30 * 24 * 60
MAX_DOMAINS = 10

# Which nft set each device/IP intent fills (domains go to Unbound instead)
NFT_SET = {"quarantine_device": "dz_quarantine", "block_device_internet": "dz_noinet",
           "untrust_device": "dz_untrusted", "block_ip": "dz_block_v4"}


class Invalid(Exception):
    pass


# ---------------- alert tuning (0.8) ----------------
# Suricata's own engine events (decoder/stream/app-layer anomalies) carry sids
# 2200000-2299999; they are about packets, not a device, so they may be tuned
# network-wide. Everything else is tuned for one device.
ENGINE_SIDS = range(2200000, 2300000)
# Only informational / protocol-anomaly families may be SUPPRESSED. Anything
# else (malware, trojan, CnC, exploit, attack responses...) can only be LIMITED,
# so a device that turns bad still shows up at least once an hour.
SUPPRESSIBLE_PREFIXES = ("ET INFO ", "ET POLICY ", "ET HUNTING ", "SURICATA ")
TUNE_ACTIONS = ("limit", "suppress")
TUNE_DEFAULT_MINUTES = 30 * 24 * 60


def tune_options(sid, signature, severity):
    """Which tuning actions Dazfire allows for an alert (the dashboard shows only these)."""
    sig = signature or ""
    if severity == 1 or not sig.startswith(SUPPRESSIBLE_PREFIXES):
        return ["limit"]
    return ["limit", "suppress"]


def _tune(conn, intent, cfg):
    sid = intent.get("sid")
    if not isinstance(sid, int) or isinstance(sid, bool) or not 1 <= sid <= 9_999_999_999:
        raise Invalid("sid must be a Suricata signature id")
    action = intent.get("action")
    if action not in TUNE_ACTIONS:
        raise Invalid("action must be limit or suppress")
    # Signature text, severity and direction come from Dazfire's own alert records,
    # never from the request (which could come from the AI or a tampered page).
    row = conn.execute("SELECT signature, severity FROM alerts WHERE signature_id=? ORDER BY ts DESC LIMIT 1",
                       (sid,)).fetchone()
    if not row:
        raise Invalid(f"no recorded alert with sid {sid}")
    signature, severity = row[0] or "", row[1]
    if action not in tune_options(sid, signature, severity):
        raise Invalid("this alert can only be limited, not suppressed: it isn't an informational alert "
                      "(or it is high severity), so Dazfire keeps showing it at least once an hour")
    mac = intent.get("mac")
    if mac in (None, ""):
        if sid not in ENGINE_SIDS:
            raise Invalid("choose the device to tune this alert for")
        dev, track = None, "by_rule"
    else:
        dev = _device(conn, mac, cfg.router_macs)
        ip = dev["ip"]
        if not ip:
            raise Invalid("this device has no current address; alert tuning needs one")
        n_src = conn.execute("SELECT COUNT(*) FROM alerts WHERE signature_id=? AND src_ip=?", (sid, ip)).fetchone()[0]
        n_dst = conn.execute("SELECT COUNT(*) FROM alerts WHERE signature_id=? AND dst_ip=?", (sid, ip)).fetchone()[0]
        if n_src + n_dst == 0:
            raise Invalid("that device hasn't triggered this alert")
        track = "by_src" if n_src >= n_dst else "by_dst"
    return {"sid": sid, "signature": signature[:200], "severity": severity, "action": action,
            "device": dev, "track": track}


def _device(conn, mac, router_macs):
    if not isinstance(mac, str) or not MAC_RE.match(mac.lower()):
        raise Invalid("not a valid MAC address")
    mac = mac.lower()
    if mac in router_macs:
        raise Invalid("that MAC belongs to Dazfire itself")
    row = conn.execute("SELECT mac, ip, hostname, segment, name FROM devices WHERE mac=?", (mac,)).fetchone()
    if not row:
        raise Invalid(f"no known device with MAC {mac}")
    # 0.11.2: an offline device (no current address) can still be blocked ahead of time:
    # quarantine, block-internet and Untrusted all match the MAC, not the IP.
    return {"mac": row[0], "ip": row[1] or "", "hostname": row[2] or "", "segment": row[3] or "lan",
            "name": row[4] or ""}


def _who(d):
    """How a device is named in the words the owner approves."""
    if d.get("name"):
        return f'"{d["name"]}" (your name for it)'
    if d.get("hostname"):
        return f'"{d["hostname"]}" (device-supplied name)'
    return ""


def _domain(d, protected):
    if not isinstance(d, str):
        raise Invalid("domain must be text")
    d = d.strip().lower().rstrip(".")
    if d.startswith("*."):
        d = d[2:]  # "*.tiktok.com" -> tiktok.com (subdomains are blocked anyway)
    labels = d.split(".")
    if len(d) > 253 or len(labels) < 2 or not all(LABEL_RE.match(lbl) for lbl in labels):
        raise Invalid(f"'{d[:60]}' is not a valid domain (need e.g. example.com)")
    if labels[-1].isdigit():
        raise Invalid(f"'{d}' looks like an IP address; use block_ip")
    for p in protected:
        if d == p or d.endswith("." + p) or p.endswith("." + d):
            raise Invalid(f"'{d}' is protected (Dazfire needs it to work: {p})")
    return d


def _cidr(c):
    try:
        net = ipaddress.ip_network(str(c).strip(), strict=False)
    except ValueError:
        raise Invalid("not a valid IPv4 address or range")
    if net.version != 4:
        raise Invalid("only IPv4 is supported")
    if net.prefixlen < 16:
        raise Invalid(f"range /{net.prefixlen} is too large (smallest allowed prefix is /16)")
    if not net.is_global:
        raise Invalid(f"{net} is not a public internet address (private/local ranges can't be blocked here)")
    return net.with_prefixlen


def _timing(intent):
    minutes, sched = intent.get("duration_minutes"), intent.get("schedule")
    if minutes in ("", 0):
        minutes = None
    if minutes is not None and sched:
        raise Invalid("use either a duration or a schedule, not both")
    if minutes is not None:
        if not isinstance(minutes, int) or isinstance(minutes, bool) or not 1 <= minutes <= MAX_MINUTES:
            raise Invalid(f"duration must be 1-{MAX_MINUTES} minutes")
        return minutes, None
    if sched:
        if not isinstance(sched, dict):
            raise Invalid("schedule must be an object")
        start, end = str(sched.get("start", "")), str(sched.get("end", ""))
        if not HHMM_RE.match(start) or not HHMM_RE.match(end) or start == end:
            raise Invalid("schedule needs start and end as HH:MM (24-hour), and they must differ")
        days = sched.get("days") or list(DAYS)
        if not isinstance(days, list) or not days or any(str(x).lower()[:3] not in DAYS for x in days):
            raise Invalid("schedule days must be from: " + ", ".join(DAYS))
        days = [d for d in DAYS if d in {str(x).lower()[:3] for x in days}]
        return None, {"start": start, "end": end, "days": days}
    return None, None


def validate(conn, intent, cfg, active_cidrs=()):
    """Return (normalized_params, minutes, schedule, warnings) or raise Invalid."""
    if not isinstance(intent, dict):
        raise Invalid("proposal must be an object")
    t = intent.get("type")
    if t not in TYPES:
        raise Invalid(f"unsupported action '{str(t)[:40]}'. Dazfire can only quarantine devices, "
                      "block a device's internet, move a device to the Untrusted group, block domains, "
                      "or block public IPs")
    warnings = []
    if t in DEVICE_TYPES:
        dev = _device(conn, intent.get("mac"), cfg.router_macs)
        params = {"device": dev}
        if t == "untrust_device":
            if dev["segment"] != "lan":
                raise Invalid("that device is already " + {"iot": "Untrusted", "iso": "Isolated"}.get(
                    dev["segment"], "outside the Trusted network"))
            warnings.append("The device stays on the Trusted network, so it can still reach devices on the same "
                            "Wi-Fi directly. For full separation, join it to the Untrusted Wi-Fi (VLAN 30) "
                            "or plug it into the Isolated port.")
        elif dev["segment"] == "lan":
            warnings.append("This targets a device in the TRUSTED zone. Make sure it isn't the computer you're using now.")
    elif t == "block_domain":
        raw = intent.get("domains")
        if isinstance(raw, str):
            raw = [raw]
        if not isinstance(raw, list) or not raw:
            raise Invalid("block_domain needs at least one domain")
        if len(raw) > MAX_DOMAINS:
            raise Invalid(f"at most {MAX_DOMAINS} domains per rule")
        domains = sorted({_domain(d, cfg.enf_protected) for d in raw})
        params = {"domains": domains}
        broad = [d for d in domains if d.count(".") == 1]
        if broad:
            warnings.append("Blocks every subdomain of " + ", ".join(broad) + ".")
        warnings.append("Applies to the whole network. Devices using DNS-over-HTTPS can bypass DNS blocks.")
    elif t == "tune_alert":
        if intent.get("schedule"):
            raise Invalid("alert tuning takes a duration, not a schedule")
        params = _tune(conn, intent, cfg)
        if params["action"] == "limit":
            warnings.append("Limit applies to this alert on every device: each one still reports it at most once "
                            "an hour.")
        else:
            warnings.append("Suppressed alerts aren't recorded at all while the rule is active.")
        if not intent.get("duration_minutes") and not intent.get("schedule"):
            intent = dict(intent, duration_minutes=TUNE_DEFAULT_MINUTES)   # tuning always expires
    else:
        cidr = _cidr(intent.get("cidr"))
        net = ipaddress.ip_network(cidr)
        for other in active_cidrs:
            if net.overlaps(ipaddress.ip_network(other)):
                raise Invalid(f"{cidr} overlaps an existing IP block ({other})")
        params = {"cidr": cidr}
        if net.prefixlen < 24:
            warnings.append(f"Blocks a large range: {net.num_addresses:,} addresses.")
    minutes, sched = _timing(intent)
    return params, minutes, sched, warnings


def _days_text(days):
    if list(days) == list(DAYS):
        return "every day"
    if list(days) == list(DAYS[:5]):
        return "on weekdays"
    if list(days) == list(DAYS[5:]):
        return "on weekends"
    return "on " + ", ".join(d.capitalize() for d in days)


ZONE_NAMES = {"lan": "TRUSTED", "iot": "UNTRUSTED", "iso": "ISOLATED", "guest": "GUEST"}


def _where(d):
    return f'at {d["ip"]}' if d.get("ip") else "(offline now, no current address)"


def describe(rtype, params, minutes, sched):
    """The words the human approves. Built from validated data only."""
    if rtype in DEVICE_TYPES:
        d = params["device"]
        who = ((_who(d) + " ") if _who(d) else "unnamed device ") + \
              f'{_where(d)}, MAC {d["mac"]}, {ZONE_NAMES.get(d["segment"], d["segment"].upper())} zone'
        if rtype == "quarantine_device":
            what = f"Quarantine {who}: drop ALL of its traffic through Dazfire, including existing connections"
        elif rtype == "block_device_internet":
            what = f"Block internet access for {who}; local network traffic still allowed"
        else:
            what = (f"Move {who} to the UNTRUSTED group: no access to Dazfire's dashboard or SSH, "
                    "encrypted-DNS bypass blocked; internet still works")
    elif rtype == "tune_alert":
        d = params["device"]
        sig = f'IDS alert {params["sid"]} "{params["signature"]}"'
        if params["action"] == "suppress":
            what = (f'Stop recording {sig} for '
                    + (f'{_who(d)} {_where(d)}, MAC {d["mac"]}' if d and _who(d)
                       else f'the device {_where(d)}, MAC {d["mac"]}' if d else "every device"))
        else:
            what = f"Limit {sig} to at most one alert per hour per device"
    elif rtype == "block_domain":
        what = "Block DNS for " + ", ".join(params["domains"]) + " (and all subdomains) for every device"
    else:
        what = f"Block every device from reaching {params['cidr']}, including existing connections"
    if minutes:
        when = f"for {minutes} minutes after approval" if minutes < 120 else \
               f"for {minutes / 60:g} hours after approval" if minutes < 2880 else \
               f"for {minutes / 1440:g} days after approval"
    elif sched:
        when = f"{_days_text(sched['days'])} from {sched['start']} to {sched['end']}"
    else:
        when = "until removed"
    return f"{what}, {when}."


def schedule_active(sched, now=None):
    """True if a schedule window is open now (handles windows crossing midnight)."""
    if not sched:
        return True
    now = now or datetime.now()
    t = now.strftime("%H:%M")
    today, yesterday = DAYS[now.weekday()], DAYS[(now - timedelta(days=1)).weekday()]
    start, end, days = sched["start"], sched["end"], sched["days"]
    if start < end:
        return today in days and start <= t < end
    return (today in days and t >= start) or (yesterday in days and t < end)
