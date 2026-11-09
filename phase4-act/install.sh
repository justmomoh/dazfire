#!/usr/bin/env bash
# Dazfire Phase 4 installer — Act, with approval. Upgrades a working Phase 3.
# Run on dazfire-fw from inside the unpacked folder:  sudo ./install.sh
# Safe to re-run. Backups go to /root/dazfire-backup-<timestamp>/
set -euo pipefail
cd "$(dirname "$0")"
[[ $EUID -eq 0 ]] || { echo "Run as root (sudo ./install.sh)"; exit 1; }
say()  { echo; echo "== $* =="; }
fail() { echo "ERROR: $*" >&2; exit 1; }

say "Preflight"
[[ -f /etc/systemd/system/dazfire-ai.service ]] || fail "Phase 3 not installed"
BK="/root/dazfire-backup-$(date +%Y%m%d-%H%M%S)"
mkdir -p "$BK"
cp -a /opt/dazfire /etc/dazfire /etc/nftables.conf "$BK/"
cp -a /etc/systemd/system/dazfire-*.service "$BK/" 2>/dev/null || true
echo "Backup: $BK"

say "Access control: only the dashboard may talk to the enforcer"
getent group dazfire-ctl >/dev/null || groupadd --system dazfire-ctl
usermod -aG dazfire-ctl dazfire
if id -nG dazfire-ai | grep -qw dazfire-ctl; then gpasswd -d dazfire-ai dazfire-ctl; fi
echo "  dazfire    -> $(id -nG dazfire)"
echo "  dazfire-ai -> $(id -nG dazfire-ai)   (no dazfire-ctl: the AI cannot reach the enforcer)"

say "Installing Dazfire 0.4 code"
systemctl stop dazfire-web dazfire-ai dazfire-collector
systemctl stop dazfire-enforcer 2>/dev/null || true
rm -rf /opt/dazfire/dazfire /opt/dazfire/tests
cp -r opt/dazfire/dazfire opt/dazfire/tests /opt/dazfire/
find /opt/dazfire -name '__pycache__' -prune -exec rm -rf {} +
chown -R root:root /opt/dazfire
find /opt/dazfire -type d -exec chmod 0755 {} +
find /opt/dazfire -type f -exec chmod 0644 {} +
echo "Running tests..."
( cd /opt/dazfire && python3 -B -W ignore -m unittest discover -s tests -t . 2>&1 | grep -v -E 'INFO|unreachable' ) \
  || { rm -rf /opt/dazfire; cp -a "$BK/dazfire" /opt/dazfire; systemctl start dazfire-collector dazfire-ai dazfire-web;
       fail "tests failed; previous version restored"; }

say "Firewall ruleset (fix rule order, add dz_noinet, enforce before established)"
python3 -B patch_nft.py /etc/nftables.conf /tmp/nftables.phase4
nft -c -f /tmp/nftables.phase4 || fail "patched ruleset failed nft -c; nothing changed"
install -m 0755 /tmp/nftables.phase4 /etc/nftables.conf
rm -f /tmp/nftables.phase4
systemctl restart nftables
echo "  enforcement rules now in the forward chain:"
nft list chain inet filter forward | grep -E 'dz_(block_v4|quarantine|noinet)' | sed 's/^/    /'

say "DNS rules file for approved domain blocks"
RF=/etc/unbound/unbound.conf.d/zz-dazfire-rules.conf
[[ -f "$RF" ]] || printf '# Managed by dazfire-enforcer (approved rules). Do not edit.\nserver:\n' > "$RF"
chmod 0644 "$RF"
unbound-checkconf >/dev/null && echo "  unbound-checkconf OK"

say "Commands and services"
install -m 0755 usr/local/sbin/dazfire-set-pin /usr/local/sbin/dazfire-set-pin
install -m 0755 usr/local/sbin/dazfire-set-key /usr/local/sbin/dazfire-set-key
install -m 0755 usr/local/sbin/dazfire-redteam /usr/local/sbin/dazfire-redteam
for u in dazfire-enforcer dazfire-web dazfire-ai dazfire-collector; do
  install -m 0644 "etc/systemd/system/$u.service" "/etc/systemd/system/$u.service"
done
grep -q '^\[enforcer\]' /etc/dazfire/dazfire.conf || cat >> /etc/dazfire/dazfire.conf <<'EOF'

[enforcer]
# Proposals not approved within this time expire
pending_ttl_minutes = 30
max_active = 200
EOF
systemctl daemon-reload
systemctl enable dazfire-enforcer >/dev/null
systemctl start dazfire-collector dazfire-enforcer dazfire-ai
sleep 2
systemctl start dazfire-web

if [[ ! -s /etc/dazfire/approval.pin ]]; then
  say "Approval PIN"
  echo "You'll type this PIN in the dashboard to approve or remove firewall rules."
  /usr/local/sbin/dazfire-set-pin || echo "  Skipped. Set it later: sudo dazfire-set-pin"
fi

say "Verifying privilege separation"
SOCK=/run/dazfire-enforcer/ctl.sock
ls -l "$SOCK"
probe() { sudo -u "$1" python3 -c "import socket,sys; s=socket.socket(socket.AF_UNIX); s.connect(sys.argv[1])" "$SOCK" 2>/dev/null; }
if probe dazfire;    then echo "  dashboard (dazfire)  -> enforcer: CAN connect (correct)"; else echo "  WARNING: dashboard cannot reach the enforcer"; fi
if probe dazfire-ai; then echo "  WARNING: AI user CAN reach the enforcer (should not)"; else echo "  AI (dazfire-ai)      -> enforcer: BLOCKED (correct)"; fi

say "Status"
for s in nftables unbound dazfire-collector dazfire-enforcer dazfire-ai dazfire-web; do
  printf '  %-18s %s\n' "$s" "$(systemctl is-active "$s")"
done
python3 -c "import sys; sys.path.insert(0,'/opt/dazfire'); import dazfire; print('  version', dazfire.__version__)"
echo
echo "Done. Reload the dashboard (Ctrl+F5) and see the new 'Firewall rules' card."
