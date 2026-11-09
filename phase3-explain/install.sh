#!/usr/bin/env bash
# Dazfire Phase 3 installer — Explain (AI layer). Upgrades a working Phase 2.
# Run on dazfire-fw from inside the unpacked folder:  sudo ./install.sh
# Safe to re-run. Backups go to /root/dazfire-backup-<timestamp>/
set -euo pipefail
cd "$(dirname "$0")"
[[ $EUID -eq 0 ]] || { echo "Run as root (sudo ./install.sh)"; exit 1; }
say()  { echo; echo "== $* =="; }
fail() { echo "ERROR: $*" >&2; exit 1; }

say "Preflight"
[[ -d /opt/dazfire/dazfire && -f /etc/dazfire/dazfire.conf ]] || fail "Phase 2 not installed"
id dazfire >/dev/null 2>&1 || fail "user 'dazfire' missing (Phase 2 not installed?)"
CONF=/etc/dazfire/dazfire.conf
BK="/root/dazfire-backup-$(date +%Y%m%d-%H%M%S)"
mkdir -p "$BK"
cp -a /opt/dazfire /etc/dazfire "$BK/"
for u in dazfire-web dazfire-collector; do cp -a "/etc/systemd/system/$u.service" "$BK/" 2>/dev/null || true; done
echo "Backup: $BK"

say "Service account for the AI (holds the API key, nothing else)"
id dazfire-ai >/dev/null 2>&1 || useradd --system --gid dazfire --no-create-home \
                                         --home-dir /nonexistent --shell /usr/sbin/nologin dazfire-ai
id dazfire-ai

say "Installing Dazfire 0.3 code"
systemctl stop dazfire-web dazfire-collector
systemctl stop dazfire-ai 2>/dev/null || true
rm -rf /opt/dazfire/dazfire /opt/dazfire/tests
cp -r opt/dazfire/dazfire opt/dazfire/tests /opt/dazfire/
find /opt/dazfire -name '__pycache__' -prune -exec rm -rf {} +
chown -R root:root /opt/dazfire
find /opt/dazfire -type d -exec chmod 0755 {} +
find /opt/dazfire -type f -exec chmod 0644 {} +

echo "Running tests..."
( cd /opt/dazfire && python3 -B -m unittest discover -s tests -t . 2>&1 \
    | grep -v -E 'ResourceWarning|if method|tracemalloc|INFO|unreachable' ) || fail "tests failed; restore from $BK"

say "Updating configuration ($CONF)"
add_key() {  # add_key <section> <key> <value>, only if the key is missing
  grep -qE "^$2[[:space:]]*=" "$CONF" && return 0
  if grep -q "^\[$1\]" "$CONF"; then
    sed -i "/^\[$1\]/a $2 = $3" "$CONF"
  else
    printf '\n[%s]\n%s = %s\n' "$1" "$2" "$3" >> "$CONF"
  fi
  echo "  added [$1] $2 = $3"
}
add_key network search_domains "lan.dazfire.home,iot.dazfire.home"
add_key web allowed_hosts "10.10.10.1,fw.dazfire.home,localhost,127.0.0.1"
if ! grep -q '^\[ai\]' "$CONF"; then
  cat >> "$CONF" <<'EOF'

[ai]
# anthropic | offline
provider = anthropic
model = claude-haiku-5-5
# Spending guardrails
max_calls_per_hour = 30
daily_budget_usd = 1.00
# USD per million tokens for the model above; check current pricing
price_in_per_mtok = 0.10
price_out_per_mtok = 0.50
EOF
  echo "  added [ai] section"
fi

say "Cleaning DNS search-domain retries from existing data"
python3 -B - <<'EOF'
import sqlite3
c = sqlite3.connect("/var/lib/dazfire/dazfire.db")
n = c.execute("DELETE FROM dns WHERE query LIKE '%.%.lan.dazfire.home' OR query LIKE '%.%.iot.dazfire.home'").rowcount
c.commit(); print(f"  removed {n} retry rows")
EOF

say "Installing commands and services"
install -m 0755 usr/local/sbin/dazfire-set-key /usr/local/sbin/dazfire-set-key
install -m 0755 usr/local/sbin/dazfire-redteam /usr/local/sbin/dazfire-redteam
[[ -f /etc/dazfire/anthropic.key ]] || install -m 0600 -o root -g root /dev/null /etc/dazfire/anthropic.key
for u in dazfire-ai dazfire-web dazfire-collector; do
  install -m 0644 "etc/systemd/system/$u.service" "/etc/systemd/system/$u.service"
done
systemctl daemon-reload
systemctl enable dazfire-ai >/dev/null
systemctl start dazfire-collector
systemctl start dazfire-ai
systemctl start dazfire-web

if [[ ! -s /etc/dazfire/anthropic.key ]]; then
  say "API key"
  read -rp "Set your Anthropic API key now? [Y/n] " ok
  if [[ "${ok,,}" != "n" ]]; then /usr/local/sbin/dazfire-set-key || true; fi
fi

say "Status"
sleep 3
for s in dazfire-collector dazfire-ai dazfire-web; do printf '  %-18s %s\n' "$s" "$(systemctl is-active "$s")"; done
ls -l /run/dazfire-ai/ai.sock 2>/dev/null || echo "  (AI socket not present yet: journalctl -u dazfire-ai)"
journalctl -u dazfire-ai -n 1 --no-pager -o cat || true
echo
echo "Done. Reload the dashboard (Ctrl+F5). Next: sudo dazfire-redteam"
