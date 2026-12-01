#!/usr/bin/env bash
# Dazfire 0.2.1 update — run on dazfire-fw from inside the unpacked kit:  sudo ./update.sh
# Fixes: (1) ghost device created from the router's own MAC
#        (2) LAN<->IoT flows and alerts recorded twice (seen on both interfaces)
# Then repairs the existing database. Safe to re-run.
set -euo pipefail
cd "$(dirname "$0")"
[[ $EUID -eq 0 ]] || { echo "Run as root (sudo ./update.sh)"; exit 1; }
fail() { echo "ERROR: $*" >&2; exit 1; }

LAN=$(sed -nE 's/^define LAN *= *"([^"]+)".*/\1/p' /etc/nftables.conf)
IOT=$(sed -nE 's/^define IOT *= *"([^"]+)".*/\1/p' /etc/nftables.conf)
WAN=$(sed -nE 's/^define WAN *= *"([^"]+)".*/\1/p' /etc/nftables.conf)
MACS=$(for i in $WAN $LAN ${IOT:-}; do cat "/sys/class/net/$i/address"; done | paste -sd, -)
[[ -n "$MACS" ]] || fail "could not read interface MACs"
echo "Dazfire's own interface MACs: $MACS"

BK="/root/dazfire-backup-$(date +%Y%m%d-%H%M%S)"
mkdir -p "$BK"
systemctl stop dazfire-web dazfire-collector
cp -a /opt/dazfire "$BK/" && cp -a /etc/dazfire "$BK/"
cp -a /var/lib/dazfire/dazfire.db "$BK/" 2>/dev/null || true
echo "Backup: $BK"

rm -rf /opt/dazfire/dazfire /opt/dazfire/tests
cp -r opt/dazfire/dazfire opt/dazfire/tests opt/dazfire/repair_db.py /opt/dazfire/
find /opt/dazfire -name '__pycache__' -prune -exec rm -rf {} +
chown -R root:root /opt/dazfire
find /opt/dazfire -type d -exec chmod 0755 {} +
find /opt/dazfire -type f -exec chmod 0644 {} +

echo "Running tests..."
( cd /opt/dazfire && python3 -B -m unittest discover -s tests -t . 2>&1 | grep -v -E 'ResourceWarning|if method|tracemalloc' ) \
  || fail "tests failed; restore from $BK"

if grep -q '^router_macs' /etc/dazfire/dazfire.conf; then
  sed -i "s/^router_macs.*/router_macs = $MACS/" /etc/dazfire/dazfire.conf
else
  sed -i "/^router_ips/a router_macs = $MACS" /etc/dazfire/dazfire.conf
fi
grep '^router_macs' /etc/dazfire/dazfire.conf

echo "Repairing existing data..."
( cd /opt/dazfire && python3 -B repair_db.py )

systemctl start dazfire-collector
sleep 3
systemctl start dazfire-web
printf '  %-18s %s\n' dazfire-collector "$(systemctl is-active dazfire-collector)" \
                      dazfire-web       "$(systemctl is-active dazfire-web)"
echo "Done. Refresh the dashboard."
