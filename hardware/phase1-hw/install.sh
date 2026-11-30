#!/usr/bin/env bash
# Dazfire Phase 1, hardware edition: zones, VLAN trunk, guest and management.
# Run as root on a fresh Debian 13 install, from the unpacked folder:
#     sudo ./install.sh
# Run it at the CONSOLE (keyboard + monitor), not over Wi-Fi SSH: the installer
# turns the built-in Wi-Fi off and restarts networking.
# Backs up anything it replaces to /root/dazfire-backup-<timestamp>/
set -euo pipefail
cd "$(dirname "$0")"
[[ $EUID -eq 0 ]] || { echo "Run as root (sudo ./install.sh)"; exit 1; }
say()  { echo; echo "== $* =="; }
fail() { echo "ERROR: $*" >&2; exit 1; }

# shellcheck source=ports.conf
source ./ports.conf
GUEST="${TRUNK}.${VLAN_GUEST}"
for n in "$WAN" "$TRUSTED_PORT" "$UNTRUSTED_PORT" "$TRUNK" "$MGMT" "$GUEST"; do
  [[ "$n" =~ ^[a-zA-Z0-9._-]{1,15}$ ]] || fail "bad or too long interface name '$n' in ports.conf"
done
for v in "$VLAN_TRUSTED" "$VLAN_UNTRUSTED" "$VLAN_GUEST"; do
  if ! [[ "$v" =~ ^[0-9]+$ ]] || (( v < 2 || v > 4094 )); then fail "bad VLAN id '$v' in ports.conf"; fi
done

say "Port check"
ip -br link
missing=0
for n in "$WAN" "$TRUSTED_PORT" "$UNTRUSTED_PORT" "$TRUNK" "$MGMT"; do
  if ip link show "$n" >/dev/null 2>&1; then echo "  found   $n"; else echo "  MISSING $n"; missing=1; fi
done
(( missing == 0 )) || fail "edit ports.conf to match the names above, then re-run"
cat <<EOF

  WAN        $WAN             -> modem / upstream router
  Trusted    $TRUSTED_PORT + VLAN $VLAN_TRUSTED on $TRUNK   (10.10.10.0/24)
  Untrusted  $UNTRUSTED_PORT + VLAN $VLAN_UNTRUSTED on $TRUNK   (10.10.30.0/24)
  Guest      VLAN $VLAN_GUEST on $TRUNK ($GUEST)        (10.10.40.0/24, internet only)
  Mgmt       $MGMT                    (10.10.99.1, SSH only)
EOF
if [[ "$(cat "/sys/class/net/$WAN/carrier" 2>/dev/null || echo 0)" != 1 ]]; then
  echo
  echo "WARNING: $WAN has no cable link. Plug it into your router now: after this"
  echo "installer, the box reaches the internet through $WAN only."
  read -rp "Continue anyway? [y/N] " ok; [[ "${ok,,}" == "y" ]] || exit 1
fi
if [[ -n "${SSH_CONNECTION:-}" ]]; then
  echo
  echo "WARNING: you are connected over SSH. Networking restarts and Wi-Fi is turned"
  echo "off near the end, so this session will drop. Prefer the console."
  read -rp "Continue anyway? [y/N] " ok; [[ "${ok,,}" == "y" ]] || exit 1
fi
read -rp "Install with this layout? [y/N] " ok; [[ "${ok,,}" == "y" ]] || exit 1

say "Installing packages (uses the current connection)"
apt-get update
DEBIAN_FRONTEND=noninteractive apt-get install -y \
  nftables kea-dhcp4-server unbound python3 tcpdump curl dnsutils bridge-utils vlan ethtool

say "Rendering configs from ports.conf"
STAGE=$(mktemp -d)
render() {
  sed -e "s/@WAN@/$WAN/g" -e "s/@TRUSTED_PORT@/$TRUSTED_PORT/g" -e "s/@UNTRUSTED_PORT@/$UNTRUSTED_PORT/g" \
      -e "s/@TRUNK@/$TRUNK/g" -e "s/@MGMT@/$MGMT/g" -e "s/@GUEST@/$GUEST/g" \
      -e "s/@VLAN_TRUSTED@/$VLAN_TRUSTED/g" -e "s/@VLAN_UNTRUSTED@/$VLAN_UNTRUSTED/g" \
      -e "s/@VLAN_GUEST@/$VLAN_GUEST/g" "templates/$1" > "$STAGE/$1"
  ! grep -n '@[A-Z_]*@' "$STAGE/$1" || fail "unrendered placeholder in $1"
}
render interfaces; render nftables.conf; render kea-dhcp4.conf

say "Validating before anything changes"
nft -c -f "$STAGE/nftables.conf"
ifquery -i "$STAGE/interfaces" --list >/dev/null
unbound-checkconf etc/unbound/unbound.conf.d/dazfire.conf >/dev/null 2>&1 || true   # full check after install
# Kea refuses to check a config whose interfaces don't exist yet (the bridges
# are created later), so check it in a throwaway network namespace that has
# stand-in interfaces with the same names. Run as _kea from /etc/kea, because
# AppArmor blocks Kea from reading files elsewhere.
KEA_USER=_kea
id "$KEA_USER" >/dev/null 2>&1 || KEA_USER=root
KEA_NEW=/etc/kea/kea-dhcp4.conf.dazfire-new
install -m 0640 -o root -g "$KEA_USER" "$STAGE/kea-dhcp4.conf" "$KEA_NEW"
ip netns del dzkeacheck 2>/dev/null || true
ip netns add dzkeacheck
for n in br-trusted br-untrusted "$GUEST" "$MGMT"; do ip -n dzkeacheck link add "$n" type bridge; done
ip -n dzkeacheck addr add 10.10.10.1/24 dev br-trusted
ip -n dzkeacheck addr add 10.10.30.1/24 dev br-untrusted
ip -n dzkeacheck addr add 10.10.40.1/24 dev "$GUEST"
ip -n dzkeacheck addr add 10.10.99.1/24 dev "$MGMT"
KEA_OK=1
if [[ "$KEA_USER" != root ]]; then
  ip netns exec dzkeacheck sudo -u "$KEA_USER" kea-dhcp4 -t "$KEA_NEW" || KEA_OK=0
else
  ip netns exec dzkeacheck kea-dhcp4 -t "$KEA_NEW" || KEA_OK=0
fi
ip netns del dzkeacheck
rm -f "$KEA_NEW"
(( KEA_OK == 1 )) || fail "Kea DHCP config check failed; nothing changed"

BK="/root/dazfire-backup-$(date +%Y%m%d-%H%M%S)"
mkdir -p "$BK"
backup() { [[ -e "$1" ]] && mkdir -p "$BK$(dirname "$1")" && cp -a "$1" "$BK$1" || true; }
FILES=(/etc/network/interfaces /etc/nftables.conf /etc/kea/kea-dhcp4.conf
       /etc/unbound/unbound.conf.d/dazfire.conf /etc/sysctl.d/99-dazfire.conf
       /etc/systemd/system/dazfire-blocklist.service /etc/systemd/system/dazfire-blocklist.timer
       /usr/local/sbin/dazfire-blocklist-update /etc/dhcp/dhclient.conf)
for f in "${FILES[@]}"; do backup "$f"; done
chmod -R go-rwx "$BK"     # the old interfaces file may hold your Wi-Fi password
echo "Backup: $BK"

say "Installing configs"
install -m 0644 "$STAGE/interfaces" /etc/network/interfaces.dazfire
install -m 0755 "$STAGE/nftables.conf" /etc/nftables.conf
install -m 0640 -o root -g "$KEA_USER" "$STAGE/kea-dhcp4.conf" /etc/kea/kea-dhcp4.conf
for f in /etc/unbound/unbound.conf.d/dazfire.conf /etc/sysctl.d/99-dazfire.conf \
         /etc/systemd/system/dazfire-blocklist.service /etc/systemd/system/dazfire-blocklist.timer \
         /etc/systemd/system/dazfire-dhcp-watch.service; do
  install -D -m 0644 ".$f" "$f"
done
install -m 0755 usr/local/sbin/dazfire-blocklist-update /usr/local/sbin/dazfire-blocklist-update
install -m 0755 usr/local/sbin/dazfire-dhcp-watch /usr/local/sbin/dazfire-dhcp-watch
grep -q 'supersede domain-name-servers 127.0.0.1' /etc/dhcp/dhclient.conf 2>/dev/null \
  || cat etc/dhcp/dhclient.conf.append >> /etc/dhcp/dhclient.conf
echo 8021q > /etc/modules-load.d/dazfire.conf
modprobe 8021q
unbound-checkconf

say "Applying firewall and kernel settings"
sysctl --system >/dev/null
systemctl enable nftables >/dev/null
systemctl restart nftables    # loads /etc/nftables.conf; shows "active (exited)" when healthy

say "Switching networking (Wi-Fi off, wired zones on)"
if [[ -n "$WIFI" ]] && ip link show "$WIFI" >/dev/null 2>&1; then
  ifdown "$WIFI" 2>/dev/null || true
  ip link set "$WIFI" down || true
  pkill -f "wpa_supplicant.*$WIFI" 2>/dev/null || true
  # A firewall must not keep a side door onto another network: keep Wi-Fi off for good.
  printf '# Dazfire: built-in Wi-Fi stays off (the access point handles Wi-Fi)\nblacklist iwlwifi\nblacklist iwlmvm\n' \
    > /etc/modprobe.d/dazfire-no-wifi.conf
  echo "  $WIFI turned off and its driver blocked at boot"
fi
mv /etc/network/interfaces.dazfire /etc/network/interfaces
systemctl restart networking || { ifup -a || true; }
sleep 3
ip -br addr | grep -E "br-|$WAN|$MGMT|$GUEST" || true

say "Starting DNS and DHCP"
systemctl enable --now unbound >/dev/null
systemctl restart unbound
systemctl enable --now kea-dhcp4-server >/dev/null
systemctl restart kea-dhcp4-server
echo "nameserver 127.0.0.1" > /etc/resolv.conf

systemctl daemon-reload
systemctl enable --now dazfire-blocklist.timer >/dev/null
# Kea only serves networks that are up when it starts; this restarts it when a
# zone's port comes up later (e.g. the first laptop, or the management port)
systemctl enable --now dazfire-dhcp-watch >/dev/null
say "First blocklist download"
/usr/local/sbin/dazfire-blocklist-update || echo "WARN: blocklist update failed (is $WAN cabled to the router?), continuing"

say "Status"
for s in nftables unbound kea-dhcp4-server dazfire-dhcp-watch; do printf '  %-18s %s\n' "$s" "$(systemctl is-active "$s")"; done
printf '  %-18s %s\n' "firewall rules" "$(nft list chain inet filter forward >/dev/null 2>&1 && echo loaded || echo MISSING)"
printf '  %-18s %s\n' "WAN address" "$(ip -4 -br addr show "$WAN" | awk '{print $3}')"
printf '  %-18s %s\n' "internet" "$(curl -s -m 5 -o /dev/null -w '%{http_code}' https://deb.debian.org/ || echo none)"
rm -rf "$STAGE"
echo
echo "Done. Next: plug a laptop into $TRUSTED_PORT (gets 10.10.10.x) and run the checks in README.md."
echo "SSH from now on:  ssh dazzle@10.10.10.1  (Trusted port)  or  ssh dazzle@10.10.99.1  (Mgmt port)"
