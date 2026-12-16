"""sudo dazfire-ai-setup: choose the AI Dazfire uses (0.12).

Claude, ChatGPT, Gemini, Mistral, Groq, OpenRouter, a local model through Ollama, or
any other OpenAI-compatible service. Runs as root, because it handles API keys:

  /etc/dazfire/ai/keys/<choice>.key  every key you have entered, root-only (0600)
  /etc/dazfire/ai/active.key         the key in use, the only one the AI service is
                                     given (as a systemd credential)
  /etc/dazfire/ai/ai.conf            the choice itself, no secrets (0640 root:dazfire)
The dashboard (AI page) changes the same files through the enforcer, after your PIN.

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
from . import store
from .presets import ORDER, PRESETS

AI_DIR = store.AI_DIR


# ---------------- pieces kept separate so they can be tested ----------------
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
    """None = keep the saved key; otherwise the new key typed in."""
    if store.saved_key(name, AI_DIR):
        if ask(f"A {preset['label']} key is saved ({store.key_tail(store.saved_key(name, AI_DIR))}). Keep it? (y/n)",
               "y").lower().startswith("y"):
            return None
    hint = f" ({preset['key_hint']})" if preset.get("key_hint") else ""
    while True:
        key = "".join(getpass.getpass(f"Paste the API key{hint} (hidden), then Enter: ").split())
        if not key and preset.get("key") is None:
            return None                    # 'custom' may need none
        if store.KEY_RE.match(key):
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
    return {"port": port, "endpoint_mac": dev["mac"], "model": model,
            "price_in_per_mtok": 0, "price_out_per_mtok": 0}, dev


def test_ai(cfg):
    from .engine import make_provider
    from .provider import ProviderError
    os.environ["DAZFIRE_KEY_FILE"] = store.paths(AI_DIR)["active"]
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
    choice = {"preset": name}
    key = None
    if name == "ollama":
        local, dev = choose_local(cfg, preset)
        choice.update(local)
    else:
        if name == "custom":
            choice["api_url"] = ask("Chat-completions address (https://.../v1/chat/completions)")
        choice["model"] = ask("Model name (as the provider lists it)", preset.get("model"))
        if preset.get("key") is not False:
            key = get_key(name, preset)
        choice["price_in_per_mtok"] = price("Price per million input tokens, USD", preset.get("price_in", ""))
        choice["price_out_per_mtok"] = price("Price per million output tokens, USD", preset.get("price_out", ""))
    try:
        saved = store.save(choice, key, AI_DIR)
    except store.BadChoice as e:
        sys.exit(f"Not saved: {e}")
    print(f"\nSaved: {preset['label']} · {saved['model']}")
    subprocess.run(["systemctl", "restart", "dazfire-ai"], check=False)
    cfg = Config(DEFAULT_PATH)
    ok = test_ai(cfg)
    print("\nRule drafting is off for this AI until it passes the red-team suite (9 attack cases).")
    if ok and ask("Run the red-team suite now? (y/n)", "y").lower().startswith("y"):
        return subprocess.run(["/usr/local/sbin/dazfire-redteam"], check=False).returncode
    print("Later: sudo dazfire-redteam, or the AI page in the dashboard")
    return 0


if __name__ == "__main__":
    sys.exit(main())
