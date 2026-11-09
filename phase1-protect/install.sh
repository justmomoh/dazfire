#!/usr/bin/env bash
# Dazfire Phase 1 installer — run as root on a fresh Debian 13 VM
# from inside the unpacked dazfire-phase1 folder:   sudo ./install.sh
#
# Backs up anything it replaces to /root/dazfire-backup-<timestamp>/
# Run from the VM CONSOLE (not SSH) — networking restarts at the end.

set -euo pipefail
cd "$(dirname "$0")"

[[ $EUID -eq 0 ]] || { echo "Run as root (sudo ./install.sh)"; exit 1; }

echo "== Interface check =="
ip -br link
read -rp "Do ens33 (WAN), ens34 (LAN), ens35 (IoT) match the names above? [y/N] " ok
if [[ "${ok,,}" != "y" ]]; then
  echo "Edit the interface names in etc/network/interfaces, etc/nftables.conf"
  echo "and etc/kea/kea-dhcp4.conf first, then re-run."
  exit 1
fi

echo "== Installing packages =="
apt-get update
DEBIAN_FRONTEND=noninteractive apt-get install -y \
  nftables kea-dhcp4-server unbound python3 tcpdump curl dnsutils

BK="/root/dazfire-backup-$(date +%Y%m%d-%H%M%S)"
mkdir -p "$BK"
backup() { [[ -e "$1" ]] && mkdir -p "$BK$(dirname "$1")" && cp -a "$1" "$BK$1" || true; }

FILES=(
  /etc/network/interfaces
  /etc/nftables.conf
  /etc/kea/kea-dhcp4.conf
  /etc/unbound/unbound.conf.d/dazfire.conf
  /etc/sysctl.d/99-dazfire.conf
  /etc/systemd/system/dazfire-blocklist.service
  /etc/systemd/system/dazfire-blocklist.timer
  /usr/local/sbin/dazfire-blocklist-update
)

echo "== Copying configs (backups in $BK) =="
for f in "${FILES[@]}"; do
  backup "$f"
  install -D -m 0644 ".$f" "$f"
done
chmod 0755 /usr/local/sbin/dazfire-blocklist-update
chmod 0755 /etc/nftables.conf

backup /etc/dhcp/dhclient.conf
grep -q 'supersede domain-name-servers 127.0.0.1' /etc/dhcp/dhclient.conf 2>/dev/null \
  || cat etc/dhcp/dhclient.conf.append >> /etc/dhcp/dhclient.conf

# Debian runs Kea as the _kea user under AppArmor, and /etc/kea is owned by
# _kea. Match the package's ownership, and validate AS _kea: running the
# check as root is blocked by AppArmor ("Unable to open file").
KEA_USER=_kea
id "$KEA_USER" >/dev/null 2>&1 || KEA_USER=root
chown "root:$KEA_USER" /etc/kea/kea-dhcp4.conf
chmod 0640 /etc/kea/kea-dhcp4.conf

echo "== Validating =="
nft -c -f /etc/nftables.conf
if [[ "$KEA_USER" != root ]]; then
  sudo -u "$KEA_USER" kea-dhcp4 -t /etc/kea/kea-dhcp4.conf
else
  kea-dhcp4 -t /etc/kea/kea-dhcp4.conf
fi
unbound-checkconf

echo "== Applying =="
sysctl --system >/dev/null
systemctl enable --now nftables
systemctl restart networking
systemctl enable --now unbound
systemctl enable --now kea-dhcp4-server
systemctl restart kea-dhcp4-server

# Make the box itself use Unbound now (dhclient keeps it that way on renew)
echo "nameserver 127.0.0.1" > /etc/resolv.conf

systemctl daemon-reload
systemctl enable --now dazfire-blocklist.timer
echo "== First blocklist download =="
/usr/local/sbin/dazfire-blocklist-update || echo "WARN: blocklist update failed (check WAN), continuing"

echo
echo "Done. Run the checks in README.md section 5."
