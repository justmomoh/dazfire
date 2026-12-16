"""Where the AI choice and keys live, and the one function that changes them (0.13).

Used by `dazfire-ai-setup` (command line) and by the enforcer (dashboard AI settings,
after a PIN). Both run as root; nothing else may write here.

  /etc/dazfire/ai/            0750 root:dazfire
      ai.conf                 0640 the choice (provider, model, address): no secrets
      active.key              0600 the key in use: the only one the AI service is given
      keys/<choice>.key       0600 every key entered, so switching back needs no re-typing
"""
import ipaddress
import json
import os
import re
import tempfile
from urllib.parse import urlparse

from .presets import PRESETS

AI_DIR = "/etc/dazfire/ai"
MAC_RE = re.compile(r"^([0-9a-f]{2}:){5}[0-9a-f]{2}$")
MODEL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/@+-]{0,127}$")
KEY_RE = re.compile(r"^[\x21-\x7e]{20,400}$")       # printable, no spaces


class BadChoice(ValueError):
    pass


def paths(base=AI_DIR):
    return {"dir": base, "conf": os.path.join(base, "ai.conf"), "active": os.path.join(base, "active.key"),
            "keys": os.path.join(base, "keys")}


HOME_NETS = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8",
                                                "::1/128", "fc00::/7")]


def home_address(host):
    """True only for addresses that can be on your own network (RFC 1918, loopback,
    unique-local). Python's is_private is wider: it also says yes to documentation
    and reserved ranges, which are not 'my machine at home'."""
    try:
        a = ipaddress.ip_address(host)
    except ValueError:
        return host == "localhost"
    return any(a in n for n in HOME_NETS if n.version == a.version)


_private = home_address


def validate(choice):
    """Check a choice from any source (a person typed it): returns a clean copy."""
    name = choice.get("preset")
    if name not in PRESETS:
        raise BadChoice("unknown AI choice")
    p = PRESETS[name]
    out = {"preset": name, "provider": p["provider"], "token_param": p.get("token_param", "max_tokens"),
           "timeout": int(p.get("timeout", 90)), "endpoint_mac": ""}
    model = str(choice.get("model") or "").strip()
    if not MODEL_RE.match(model):
        raise BadChoice("model name: letters, digits and . _ : / @ + - only (as the provider lists it)")
    out["model"] = model
    if name == "ollama":
        mac = str(choice.get("endpoint_mac") or "").lower()
        if not MAC_RE.match(mac):
            raise BadChoice("choose the machine that runs Ollama")
        port = str(choice.get("port") or "11434")
        if not port.isdigit() or not 1 <= int(port) <= 65535:
            raise BadChoice("port must be a number from 1 to 65535")
        out["endpoint_mac"] = mac
        out["api_url"] = p["url"].replace("11434", port)
    elif name == "custom":
        url = str(choice.get("api_url") or "").strip()
        u = urlparse(url)
        if u.scheme not in ("https", "http") or not u.hostname or any(c in url for c in "\r\n []{}"):
            raise BadChoice("address must look like https://host/v1/chat/completions")
        if u.scheme == "http" and not _private(u.hostname):
            raise BadChoice("plain http:// is only allowed to a machine on your own network; use https://")
        out["api_url"] = url
    else:
        out["api_url"] = p["url"]                     # fixed: a preset's address can't be redirected
    for k, d in (("price_in_per_mtok", p.get("price_in", 0)), ("price_out_per_mtok", p.get("price_out", 0))):
        v = choice.get(k, d)
        try:
            v = float(v if v not in ("", None) else d or 0)
        except (TypeError, ValueError):
            raise BadChoice("prices are US dollars per million tokens")
        if not 0 <= v < 1000:
            raise BadChoice("prices are US dollars per million tokens (0 to 999)")
        out[k] = v
    return out


def render(choice):
    lines = ["# Written by Dazfire (dazfire-ai-setup or the dashboard). No secrets: keys are in keys/ (root-only).",
             "[ai]"]
    for k in ("preset", "provider", "model", "api_url", "endpoint_mac", "token_param",
              "price_in_per_mtok", "price_out_per_mtok", "timeout"):
        lines.append(f"{k} = {choice[k]}")
    return "\n".join(lines) + "\n"


def _write(path, text, mode, gid=-1):
    d = os.path.dirname(path)
    fd, tmp = tempfile.mkstemp(prefix=".tmp-", dir=d)
    with os.fdopen(fd, "w") as f:
        f.write(text)
    if os.geteuid() == 0:
        os.chown(tmp, 0, gid)
    os.chmod(tmp, mode)
    os.replace(tmp, path)


def _gid(group="dazfire"):
    try:
        import grp
        return grp.getgrnam(group).gr_gid
    except (KeyError, ImportError):
        return -1


def saved_key(name, base=AI_DIR):
    try:
        with open(os.path.join(paths(base)["keys"], f"{name}.key")) as f:
            return f.read().strip()
    except OSError:
        return ""


def key_tail(key):
    return ("…" + key[-4:]) if key else ""


def save(choice, key=None, base=AI_DIR):
    """Validate and save a choice. key=None keeps the saved key for that AI; a key is
    stored under the AI's name and copied to active.key. Returns the clean choice."""
    c = validate(choice)
    p = paths(base)
    os.makedirs(p["dir"], mode=0o750, exist_ok=True)
    os.makedirs(p["keys"], mode=0o700, exist_ok=True)
    need_key = PRESETS[c["preset"]].get("key")
    if key is not None and key != "":
        key = "".join(str(key).split())
        if not KEY_RE.match(key):
            raise BadChoice("that doesn't look like an API key (20-400 characters, one line)")
        _write(os.path.join(p["keys"], f"{c['preset']}.key"), key, 0o600)
    active = key or saved_key(c["preset"], base)
    if need_key and not active:
        raise BadChoice(f"{PRESETS[c['preset']]['label']} needs an API key: enter one")
    if c["preset"] == "ollama":
        active = ""                                     # never hand a cloud key to a local machine
    _write(p["conf"], render(c), 0o640, _gid())
    _write(p["active"], active, 0o600)
    return c


def forget_key(name, base=AI_DIR):
    path = os.path.join(paths(base)["keys"], f"{name}.key")
    if os.path.exists(path):
        os.remove(path)
        return True
    return False


def saved_keys(base=AI_DIR):
    try:
        return sorted(f[:-4] for f in os.listdir(paths(base)["keys"]) if f.endswith(".key")
                      and os.path.getsize(os.path.join(paths(base)["keys"], f)) > 0)
    except OSError:
        return []


def presets_public():
    """What the dashboard may know about the choices (no secrets)."""
    return [{"id": k, "label": v["label"], "needs_key": v.get("key") is True, "local": bool(v.get("local")),
             "fixed_url": k not in ("custom", "ollama"), "model": v.get("model", ""),
             "price_in": v.get("price_in", ""), "price_out": v.get("price_out", "")}
            for k, v in PRESETS.items()]


def status_json(cfg, base=AI_DIR):
    from .engine import redteam_status
    active = ""
    try:
        with open(paths(base)["active"]) as f:
            active = f.read().strip()
    except OSError:
        pass
    return {"preset": cfg.ai_preset, "provider": cfg.ai_provider, "model": cfg.ai_model, "api_url": cfg.ai_url,
            "endpoint_mac": cfg.ai_endpoint_mac, "price_in": cfg.ai_price_in, "price_out": cfg.ai_price_out,
            "key_set": bool(active), "key_tail": key_tail(active), "saved_keys": saved_keys(base),
            "redteam": redteam_status(cfg), "presets": presets_public()}


if __name__ == "__main__":
    print(json.dumps(presets_public(), indent=1))
