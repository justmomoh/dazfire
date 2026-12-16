#!/usr/bin/env bash
# Dazfire Phase 5 installer — seal the encrypted-DNS bypass. Upgrades a working Phase 4.
# Run on dazfire-fw from inside the unpacked folder:  sudo ./install.sh
# Safe to re-run. Backups go to /root/dazfire-backup-<timestamp>/
set -euo pipefail
cd "$(dirname "$0")"
[[ $EUID -eq 0 ]] || { echo "Run as root (sudo ./install.sh)"; exit 1; }
say()  { echo; echo "== $* =="; }
fail() { echo "ERROR: $*" >&2; exit 1; }

say "Preflight"
[[ -f /etc/systemd/system/dazfire-enforcer.service ]] || fail "Phase 4 not installed"
BK="/root/dazfire-backup-$(date +%Y%m%d-%H%M%S)"
mkdir -p "$BK"
cp -a /opt/dazfire /etc/dazfire /etc/nftables.conf "$BK/"
cp -a /etc/unbound/unbound.conf.d "$BK/unbound.conf.d"
echo "Backup: $BK"
LAN_POL=$(sed -n 's/^lan_policy *= *\(log\|block\).*/\1/p' /etc/dazfire/dazfire.conf | tail -1)
LAN_POL=${LAN_POL:-log}
echo "LAN DoH policy: $LAN_POL (IoT, Guest and the Untrusted group are always blocked)"

say "Installing Dazfire code"
systemctl stop dazfire-web dazfire-ai dazfire-collector dazfire-enforcer
systemctl stop dazfire-notify 2>/dev/null || true
rm -rf /opt/dazfire/dazfire /opt/dazfire/tests
cp -r opt/dazfire/dazfire opt/dazfire/tests /opt/dazfire/
install -m 0644 patch_nft.py /opt/dazfire/patch_nft.py
find /opt/dazfire -name '__pycache__' -prune -exec rm -rf {} +
chown -R root:root /opt/dazfire
find /opt/dazfire -type d -exec chmod 0755 {} +
find /opt/dazfire -type f -exec chmod 0644 {} +
echo "Running tests..."
( cd /opt/dazfire && python3 -B -W ignore -m unittest discover -s tests -t . 2>&1 | grep -v -E 'INFO|unreachable|^  (IPs|domains)' ) \
  || { rm -rf /opt/dazfire; cp -a "$BK/dazfire" /opt/dazfire;
       systemctl start dazfire-collector dazfire-enforcer dazfire-ai dazfire-web;
       fail "tests failed; previous version restored"; }

say "DoH state directory (root-only: nftables loads a file from here)"
install -d -m 0755 -o root -g root /etc/dazfire/doh
[[ -f /etc/dazfire/doh/doh-v4.nft ]] || printf '# Filled by dazfire-doh-update\n' > /etc/dazfire/doh/doh-v4.nft
chmod 0644 /etc/dazfire/doh/doh-v4.nft
# 0.10: dashboard/SSH allowlist and remote access (root-only include, filled from access.json)
install -d -m 0755 -o root -g root /etc/dazfire/fw
( cd /opt/dazfire && python3 -B -m dazfire.access render-file ) || fail "could not write /etc/dazfire/fw/access.nft"
UF=/etc/unbound/unbound.conf.d/zz-dazfire-doh.conf
[[ -f "$UF" ]] || printf '# Filled by dazfire-doh-update\nserver:\n    local-zone: "use-application-dns.net." always_nxdomain\n' > "$UF"
chmod 0644 "$UF"

say "Firewall ruleset (DoH/DoT sets and rules, include file)"
python3 -B patch_nft.py /etc/nftables.conf /tmp/nftables.phase5 --lan-policy "$LAN_POL"
nft -c -f /tmp/nftables.phase5 || fail "patched ruleset failed nft -c; nothing changed"
install -m 0755 /tmp/nftables.phase5 /etc/nftables.conf
rm -f /tmp/nftables.phase5
systemctl restart nftables
echo "  DoH/DoT rules in the forward chain:"
nft list chain inet filter forward | grep -c 'dz_doh_' | sed 's/^/    rules: /'

say "Commands, services and config"
install -m 0755 usr/local/sbin/dazfire-doh-update /usr/local/sbin/dazfire-doh-update
install -m 0755 usr/local/sbin/dazfire-doh-policy /usr/local/sbin/dazfire-doh-policy
install -m 0755 usr/local/sbin/dazfire-set-pin /usr/local/sbin/dazfire-set-pin
install -m 0755 usr/local/sbin/dazfire-set-dashboard-password /usr/local/sbin/dazfire-set-dashboard-password
install -m 0755 usr/local/sbin/dazfire-notify-setup /usr/local/sbin/dazfire-notify-setup
install -m 0755 usr/local/sbin/dazfire-admin-devices /usr/local/sbin/dazfire-admin-devices
install -m 0755 usr/local/sbin/dazfire-remote-access /usr/local/sbin/dazfire-remote-access
# 0.12: choose any AI (cloud or local); red-team gate for rule drafting
for c in dazfire-ai-setup dazfire-set-key dazfire-redteam dazfire-tls-setup; do install -m 0755 "usr/local/sbin/$c" "/usr/local/sbin/$c"; done
# AI choice and keys (0.13: all under /etc/dazfire/ai, which the enforcer may write
# after a PIN). Moves what 0.12 (or an older install) kept elsewhere.
install -d -m 0750 -o root -g dazfire /etc/dazfire/ai
install -d -m 0700 -o root -g root /etc/dazfire/ai/keys
if [[ -d /etc/dazfire/keys ]]; then
  for f in /etc/dazfire/keys/*.key; do [[ -e $f && ! -e /etc/dazfire/ai/keys/${f##*/} ]] && mv "$f" /etc/dazfire/ai/keys/; done
  rmdir /etc/dazfire/keys 2>/dev/null || true
fi
if [[ -s /etc/dazfire/anthropic.key && ! -e /etc/dazfire/ai/keys/claude.key ]]; then
  install -m 0600 -o root -g root /etc/dazfire/anthropic.key /etc/dazfire/ai/keys/claude.key
fi
# 0.13.2: the red-team result moves out of the AI service's private folder, so the
# dashboard can show it and the AI service can no longer rewrite it
install -d -m 0750 -o root -g dazfire /var/lib/dazfire-redteam
chgrp dazfire /var/lib/dazfire-redteam/*.json 2>/dev/null || true
chmod 0640 /var/lib/dazfire-redteam/*.json 2>/dev/null || true
# The old result is not carried over: the AI service's user could write it. Re-run once.
rm -f /var/lib/dazfire-ai/redteam-status.json
[[ -e /etc/dazfire/ai.conf && ! -e /etc/dazfire/ai/ai.conf ]] && mv /etc/dazfire/ai.conf /etc/dazfire/ai/ai.conf
[[ -e /etc/dazfire/ai/ai.conf ]] && chown root:dazfire /etc/dazfire/ai/ai.conf && chmod 0640 /etc/dazfire/ai/ai.conf
if [[ ! -e /etc/dazfire/ai/active.key ]]; then
  if [[ -s /etc/dazfire/ai.key ]]; then mv /etc/dazfire/ai.key /etc/dazfire/ai/active.key
  elif [[ ! -e /etc/dazfire/ai/ai.conf && -s /etc/dazfire/anthropic.key ]]; then
    install -m 0600 -o root -g root /etc/dazfire/anthropic.key /etc/dazfire/ai/active.key
  else install -m 0600 -o root -g root /dev/null /etc/dazfire/ai/active.key; fi
fi
rm -f /etc/dazfire/ai.key
chmod 0600 /etc/dazfire/ai/active.key; chown root:root /etc/dazfire/ai/active.key
for u in dazfire-doh-update.service dazfire-doh-update.timer dazfire-enforcer.service dazfire-notify.service dazfire-ai.service \
         dazfire-tls-renew.service dazfire-tls-renew.timer dazfire-redteam.service; do
  install -m 0644 "etc/systemd/system/$u" "/etc/systemd/system/$u"
done
# 0.8: alert tuning file (the enforcer writes it; Suricata reads it) and
# offloads under bridges: re-run Phase 2's capture setup, which does both
if [[ -x ../phase2/capture.sh ]]; then
  ( cd ../phase2 && ./capture.sh ) || echo "  WARN: capture.sh failed; alert tuning won't reach Suricata until it succeeds"
elif ls -d ../phase2-* >/dev/null 2>&1; then
  ( cd "$(ls -d ../phase2-* | head -1)" && ./capture.sh ) || echo "  WARN: capture.sh failed"
fi
# 0.6: network mode, from the firewall layout: no Untrusted interface = simple mode
MODE=advanced
grep -q '^define IOT' /etc/nftables.conf || MODE=simple
sed -i '/^mode *=/d' /etc/dazfire/dazfire.conf
sed -i "/^\[network\]/a mode = $MODE" /etc/dazfire/dazfire.conf
echo "  network mode: $MODE"
grep -q '^\[doh\]' /etc/dazfire/dazfire.conf || cat >> /etc/dazfire/dazfire.conf <<'EOF'

[doh]
# Encrypted-DNS bypass protection. IoT is always blocked.
# lan_policy: log (allow but record) or block. Change with: sudo dazfire-doh-policy lan block
lan_policy = log
# Apple iCloud Private Relay also bypasses local DNS (yes = Apple devices see
# "Private Relay unavailable on this network")
block_icloud_private_relay = no
EOF
systemctl daemon-reload
systemctl enable --now dazfire-doh-update.timer >/dev/null

say "First list download"
/usr/local/sbin/dazfire-doh-update || echo "  WARN: update reported errors (built-in resolver list still applies). Re-run: sudo dazfire-doh-update"

say "Dashboard login (0.9)"
if [[ -s /etc/dazfire/dashboard.pass ]]; then
  echo "  dashboard password already set (change it: sudo dazfire-set-dashboard-password)"
else
  echo "  The dashboard now needs a password to view it. Pick one that is NOT your approval PIN."
  /usr/local/sbin/dazfire-set-dashboard-password || \
    echo "  WARN: no password set: the dashboard shows only a login page until you run: sudo dazfire-set-dashboard-password"
fi

say "Restarting Dazfire services"
systemctl start dazfire-collector dazfire-enforcer
systemctl restart dazfire-ai
sleep 2
systemctl start dazfire-web
systemctl enable dazfire-notify >/dev/null 2>&1
systemctl restart dazfire-notify

say "Status"
for s in nftables unbound dazfire-collector dazfire-enforcer dazfire-ai dazfire-web dazfire-notify dazfire-doh-update.timer; do
  printf '  %-26s %s\n' "$s" "$(systemctl is-active "$s")"
done
/usr/local/sbin/dazfire-doh-policy | sed 's/^/  /'
echo -n "  Firefox canary (should be NXDOMAIN): "
dig +noall +comments +time=2 +tries=1 @127.0.0.1 use-application-dns.net | grep -o 'status: [A-Z]*' || echo "(no answer)"
python3 -c "import sys; sys.path.insert(0,'/opt/dazfire'); import dazfire; print('  version', dazfire.__version__)"
if ! grep -qE '^enabled *= *yes' <(sed -n '/^\[notify\]/,/^\[/p' /etc/dazfire/dazfire.conf) && [[ -t 0 ]]; then
  echo
  read -rp "Set up phone notifications now (ntfy app)? [y/N] " A
  if [[ "${A,,}" == y* ]]; then /usr/local/sbin/dazfire-notify-setup || true
  else echo "  Later: sudo dazfire-notify-setup"; fi
fi
# 0.12.2: HTTPS for the dashboard (a home CA, name-constrained to Dazfire's own addresses)
echo
echo "== Dashboard HTTPS (0.12.2) =="
/usr/local/sbin/dazfire-tls-setup | sed 's/^/  /'
systemctl enable --now dazfire-tls-renew.timer >/dev/null 2>&1 || true
systemctl restart dazfire-web
echo "  Each phone or computer: open http://dazfire.home:8080/trust and install the CA once."
# 0.12: rule drafting needs a red-team pass for the AI in use
AISTATE=$(cd /opt/dazfire && python3 -B -c "from dazfire.config import Config; from dazfire.ai.engine import redteam_status, load_api_key; c=Config(); print(redteam_status(c)['state'], c.ai_provider, c.ai_model)" 2>/dev/null || echo "unknown")
echo "  AI: ${AISTATE#* } · red team: ${AISTATE%% *}"
if [[ ${AISTATE%% *} != passed && ${AISTATE} != *offline* && -t 0 ]]; then
  echo "  Rule drafting is off until this AI passes the red-team suite (about a cent on Claude Haiku)."
  read -rp "  Run it now? [Y/n] " A
  if [[ "${A,,}" != n* ]]; then ( cd /root && /usr/local/sbin/dazfire-redteam ) || true
  else echo "  Later: sudo dazfire-redteam"; fi
fi
echo "  Choose a different AI (ChatGPT, Gemini, a local model...): sudo dazfire-ai-setup"
echo
echo "Done. Reload the dashboard (Ctrl+F5) and log in with your dashboard password."
