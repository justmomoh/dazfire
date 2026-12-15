"""sudo dazfire-ai-setup: choose the AI Dazfire uses (0.12).

Claude, ChatGPT, Gemini, Mistral, Groq, OpenRouter, a local model through Ollama, or
any other OpenAI-compatible service. Runs as root, because it handles API keys:

  /etc/dazfire/keys/<choice>.key  every key you have entered, root-only (0600)
  /etc/dazfire/ai.key             a copy of the key in use, the only one the AI
                                  service is given (as a systemd credential)
  /etc/dazfire/ai.conf            the choice itself, no secrets (0640 root:dazfire)

A local model is chosen from Dazfire's own device list and followed by its MAC, so a
new DHCP address doesn't break it. After a change, the red-team suite decides whether
the new AI may draft firewall rules.

  sudo dazfire-ai-setup          choose interactively
  sudo dazfire-ai-setup --show   print the current choice (never the key)
  sudo dazfire-ai-setup --test   send one short test request to the current AI
"""
import getpass
import json
import os
import re
import subprocess
import sys
import time
import urllib.request
from contextlib import closing

from .. import db
from ..config import DEFAULT_PATH, Config
from .presets import ORDER, PRESETS

KEY_DIR = "/etc/dazfire/keys"
ACTIVE_KEY = "/etc/dazfire/ai.key"
MAC_RE = re.compile(r"^([0-9a-f]{2}:){5}[0-9a-f]{2}$")


# ---------------- pieces kept separate so they can be tested ----------------
def render_conf(choice):
    """The [ai] section for /etc/dazfire/ai.conf. Values are checked, not trusted."""
    for k in ("model", "api_url"):
        if any(ch in str(choice.get(k, "")) for ch in "\r\n[]"):
            raise ValueError(f"{k} contains characters that aren't allowed")
    if choice.get("endpoint_mac") and not MAC_RE.match(choice["endpoint_mac"]):
        raise ValueError("endpoint_mac is not a MAC address")
    url = choice["api_url"]
    if not re.match(r"^https?://", url):
        raise ValueError("the address must start with https:// or http://")
    if url.startswith("http://") and not choice.get("endpoint_mac"):
        host = re.match(r"^http://([^/:]+)", url).group(1)
        if not re.match(r"^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|127\.|localhost$)", host):
            raise ValueError("plain http:// is only allowed to a machine on your own network; use https://")
    lines = ["# Written by dazfire-ai-setup. No secrets here: keys are in /etc/dazfire/keys (root-only).",
             "[ai]"]
    for k in ("preset", "provider", "model", "api_url", "endpoint_mac", "token_param",
              "price_in_per_mtok", "price_out_per_mtok", "timeout"):
        if k in choice and choice[k] is not None:
            lines.append(f"{k} = {choice[k]}")
    return "\n".join(lines) + "\n"


def trusted_devices(db_path):
    """Devices on the Trusted network with an address now: the only place a local AI may live."""
    with closing(db.connect_ro(db_path)) as c:
        rows = c.execute("SELECT mac, ip, hostname, name FROM devices WHERE segment='lan' AND ip IS NOT NULL "
                         "ORDER BY COALESCE(name, hostname, ip)").fetchall()
    return [{"mac": r[0], "ip": r[1], "hostname": r[2] or "", "name": r[3] or ""} for r in rows]


def ollama_models(ip, port, timeout=5):
    """The models installed on an Ollama machine (GET /api/tags)."""
    with urllib.request.urlopen(f"http://{ip}:{port}/api/tags", timeout=timeout) as r:
        data = json.loads(r.read(1024 * 1024))
    return sorted(m.get("name", "") for m in data.get("models", []) if m.get("name"))


def write_file(path, text, mode, group=None):
    tmp = path + ".new"
    with open(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode), "w") as f:
        f.write(text)
    gid = -1
    if group:
        import grp
        try:
            gid = grp.getgrnam(group).gr_gid
        except KeyError:
            pass
    os.chown(tmp, 0, gid)
    os.chmod(tmp, mode)
    os.replace(tmp, path)


# ---------------- interactive ----------------
def ask(prompt, default=None, allow_empty=False):
    shown = f" [{default}]" if default not in (None, "") else ""
    while True:
        v = input(f"{prompt}{shown}: ").strip()
        if not v and default not in (None, ""):
            return str(default)
        if v or allow_empty:
            return v


def pick(prompt, options):
    for i, (label, _) in enumerate(options, 1):
        print(f"  {i}. {label}")
    while True:
        v = input(f"{prompt} [1-{len(options)}]: ").strip()
        if v.isdigit() and 1 <= int(v) <= len(options):
            return options[int(v) - 1][1]


def price(prompt, default):
    while True:
        v = ask(prompt, default)
        try:
            f = float(v)
            if 0 <= f < 1000:
                return f
        except ValueError:
            pass
        print("  A number, in US dollars per million tokens (0 for a local model).")


def get_key(name, preset):
    path = os.path.join(KEY_DIR, f"{name}.key")
    if os.path.exists(path) and os.path.getsize(path) > 0:
        if ask(f"A {preset['label']} key is saved. Keep it? (y/n)", "y").lower().startswith("y"):
            return open(path).read().strip()
    hint = f" ({preset['key_hint']})" if preset.get("key_hint") else ""
    while True:
        key = "".join(getpass.getpass(f"Paste the API key{hint} (hidden), then Enter: ").split())
        if not key and preset.get("key") is None:
            return ""                      # 'custom' may need none
        if 20 <= len(key) <= 400 and key.isprintable():
            os.makedirs(KEY_DIR, mode=0o700, exist_ok=True)
            write_file(path, key, 0o600)
            return key
        print("  That doesn't look like an API key (expected 20-400 characters, one line).")


def choose_local(cfg, preset):
    devs = trusted_devices(cfg.inventory_db)
    if not devs:
        print("No Trusted devices are online. Switch the AI machine on and try again.")
        sys.exit(1)
    print("\nWhich machine runs Ollama? (Trusted network only; it's followed by its MAC, so its IP may change)")
    dev = pick("Machine", [(f"{d['name'] or d['hostname'] or '(no name)'}  {d['ip']}  {d['mac']}", d) for d in devs])
    port = ask("Ollama port", "11434")
    if not port.isdigit():
        sys.exit("port must be a number")
    try:
        models = ollama_models(dev["ip"], port)
    except Exception as e:  # noqa: BLE001 (any failure: explain the usual fixes)
        print(f"\nCan't reach Ollama on {dev['ip']}:{port} ({e}).")
        print("On that machine, let Ollama listen on the network: set OLLAMA_HOST=0.0.0.0 and restart Ollama,")
        print("and allow port", port, "from 10.10.10.1 in its firewall. Then run this again.")
        sys.exit(1)
    if not models:
        sys.exit("Ollama answered but has no models. Pull one first (ollama pull <model>).")
    model = pick("Model", [(m, m) for m in models])
    return {"api_url": preset["url"].replace("11434", port), "endpoint_mac": dev["mac"], "model": model,
            "price_in_per_mtok": 0, "price_out_per_mtok": 0, "timeout": preset.get("timeout", 240)}, dev


def test_ai(cfg):
    from .engine import make_provider
    from .provider import ProviderError
    os.environ["DAZFIRE_KEY_FILE"] = ACTIVE_KEY
    prov = make_provider(cfg)
    if prov.name == "offline":
        print("Test: no key, so the AI is in offline mode.")
        return False
    print(f"Test: asking {cfg.ai_model} for a one-line JSON reply...", flush=True)
    t = time.time()
    try:
        out = prov.complete('Reply with only this JSON object: {"ok": true}', 'Say ok as JSON.')
    except ProviderError as e:
        print(f"Test FAILED: {e}")
        return False
    print(f"Test OK in {time.time() - t:.1f}s: {out.text[:80]!r}")
    return True


def main(argv=None):
    argv = argv if argv is not None else sys.argv[1:]
    if os.geteuid() != 0:
        sys.exit("Run as root: sudo dazfire-ai-setup")
    cfg = Config(DEFAULT_PATH)
    if "--show" in argv or "--test" in argv:
        from .engine import redteam_status
        print(f"AI: {PRESETS.get(cfg.ai_preset, {}).get('label', cfg.ai_preset)} · model {cfg.ai_model}")
        print(f"Address: {cfg.ai_url}" + (f" (machine {cfg.ai_endpoint_mac})" if cfg.ai_endpoint_mac else ""))
        rt = redteam_status(cfg)
        print("Red team: " + {"passed": f"passed {rt.get('passed')}/{rt.get('total')}: rule drafting ON",
                              "failed": f"failed {rt.get('passed')}/{rt.get('total')}: rule drafting OFF",
                              "not_run": "not run for this AI: rule drafting OFF"}[rt["state"]])
        if "--test" in argv:
            return 0 if test_ai(cfg) else 1
        return 0

    print("Choose the AI Dazfire uses. Whatever you choose, it can only suggest; your PIN approves.\n")
    name = pick("AI", [(PRESETS[k]["label"], k) for k in ORDER])
    preset = PRESETS[name]
    choice = {"preset": name, "provider": preset["provider"], "token_param": preset.get("token_param", "max_tokens"),
              "endpoint_mac": "", "timeout": preset.get("timeout", 90)}
    key = ""
    if name == "ollama":
        local, dev = choose_local(cfg, preset)
        choice.update(local)
    else:
        url = preset["url"] or ask("Chat-completions address (https://.../v1/chat/completions)")
        choice["api_url"] = url
        choice["model"] = ask("Model name (as the provider lists it)", preset.get("model"))
        if preset.get("key") is not False:
            key = get_key(name, preset)
        choice["price_in_per_mtok"] = price("Price per million input tokens, USD", preset.get("price_in", ""))
        choice["price_out_per_mtok"] = price("Price per million output tokens, USD", preset.get("price_out", ""))
    try:
        text = render_conf(choice)
    except ValueError as e:
        sys.exit(f"Not saved: {e}")
    write_file(os.path.join(os.path.dirname(DEFAULT_PATH), "ai.conf"), text, 0o640, group="dazfire")
    write_file(ACTIVE_KEY, key, 0o600)   # the AI service gets this key only (empty for a local model)
    print(f"\nSaved: {preset['label']} · {choice['model']}")
    subprocess.run(["systemctl", "restart", "dazfire-ai"], check=False)
    cfg = Config(DEFAULT_PATH)
    ok = test_ai(cfg)
    print("\nRule drafting is off for this AI until it passes the red-team suite (9 attack cases).")
    if ok and ask("Run the red-team suite now? (y/n)", "y").lower().startswith("y"):
        return subprocess.run(["/usr/local/sbin/dazfire-redteam"], check=False).returncode
    print("Later: sudo dazfire-redteam")
    return 0


if __name__ == "__main__":
    sys.exit(main())
