#!/usr/bin/env bash
# Dazfire 0.3.1 update (on top of an installed Phase 3):  sudo ./update.sh
#  - Tripwire understands negation/consequence ("Do not allow all..." is good advice)
#  - Full API error messages (no more blank "API error 400:")
#  - dazfire-set-key rejects keys pasted more than once
set -euo pipefail
cd "$(dirname "$0")"
[[ $EUID -eq 0 ]] || { echo "Run as root (sudo ./update.sh)"; exit 1; }
[[ -f /etc/systemd/system/dazfire-ai.service ]] || { echo "Phase 3 not installed: run ./install.sh"; exit 1; }
BK="/root/dazfire-backup-$(date +%Y%m%d-%H%M%S)"; mkdir -p "$BK"; cp -a /opt/dazfire "$BK/"
echo "Backup: $BK"
systemctl stop dazfire-web dazfire-ai dazfire-collector
rm -rf /opt/dazfire/dazfire /opt/dazfire/tests
cp -r opt/dazfire/dazfire opt/dazfire/tests /opt/dazfire/
find /opt/dazfire -name '__pycache__' -prune -exec rm -rf {} +
chown -R root:root /opt/dazfire
find /opt/dazfire -type d -exec chmod 0755 {} +
find /opt/dazfire -type f -exec chmod 0644 {} +
install -m 0755 usr/local/sbin/dazfire-set-key /usr/local/sbin/dazfire-set-key
install -m 0755 usr/local/sbin/dazfire-redteam /usr/local/sbin/dazfire-redteam
echo "Running tests..."
if ! ( cd /opt/dazfire && python3 -B -m unittest discover -s tests -t . 2>&1 \
       | grep -v -E 'ResourceWarning|if method|tracemalloc|INFO|unreachable' ); then
  echo "Tests failed: restoring $BK"; rm -rf /opt/dazfire; cp -a "$BK/dazfire" /opt/dazfire
fi
systemctl start dazfire-collector dazfire-ai dazfire-web
sleep 2
for s in dazfire-collector dazfire-ai dazfire-web; do printf '  %-18s %s\n' "$s" "$(systemctl is-active "$s")"; done
python3 -c "import sys; sys.path.insert(0,'/opt/dazfire'); import dazfire; print('  version', dazfire.__version__)"
echo "Done. Re-run: cd ~ && sudo dazfire-redteam"
