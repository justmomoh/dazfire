"""Device names chosen by the owner (0.11).

A device announces its own hostname over DHCP, so that name is untrusted. The owner
can give any device a name of their own; it is stored against the device's MAC
address (never its IP, which DHCP hands to other devices later) and shown wherever
Dazfire shows that device: dashboard, notifications, AI answers and rule wording.

Renaming needs the approval PIN and goes through the enforcer, which keeps the names
and writes them for the collector. The AI cannot rename anything.
"""
import json
import re
import unicodedata

MAX_LEN = 40
# letters (any language), digits, spaces and a few harmless marks
_OK = re.compile(r"[\w .,'’&()+#\-]+", re.UNICODE)


class BadName(ValueError):
    pass


def validate(name):
    """Return the cleaned name, or "" to clear it. Raises BadName."""
    if name is None:
        return ""
    if not isinstance(name, str):
        raise BadName("the name must be text")
    s = unicodedata.normalize("NFC", name)
    s = " ".join(s.split())             # collapse whitespace, no tabs or newlines
    if not s:
        return ""
    if len(s) > MAX_LEN:
        raise BadName(f"keep the name under {MAX_LEN} characters")
    if any(unicodedata.category(ch)[0] == "C" for ch in s) or not _OK.fullmatch(s):
        raise BadName("use letters, numbers, spaces and . , ' & ( ) + # - only")
    return s


def read_forget(path):
    """{mac: ts}: device records to drop if not seen since ts (0.11.1 Forget device)."""
    try:
        with open(path) as f:
            data = json.load(f)
    except (OSError, ValueError):
        return {}
    out = {}
    if isinstance(data, dict) and isinstance(data.get("forget"), dict):
        for mac, ts in list(data["forget"].items())[:10000]:
            if isinstance(mac, str) and re.fullmatch(r"([0-9a-f]{2}:){5}[0-9a-f]{2}", mac) \
                    and isinstance(ts, (int, float)):
                out[mac] = float(ts)
    return out


def read_file(path):
    """{mac: name} from the file the enforcer writes; {} if missing or unreadable."""
    try:
        with open(path) as f:
            data = json.load(f)
    except (OSError, ValueError):
        return {}
    out = {}
    if isinstance(data, dict) and isinstance(data.get("names"), dict):
        for mac, name in list(data["names"].items())[:10000]:
            try:
                n = validate(name)
            except BadName:
                continue
            if isinstance(mac, str) and re.fullmatch(r"([0-9a-f]{2}:){5}[0-9a-f]{2}", mac) and n:
                out[mac] = n
    return out
