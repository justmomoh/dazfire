#!/usr/bin/env bash
# Dazfire Phase 1: the network. One layout for any access point.
#   sudo ./install.sh                  use ports.conf (missing ports are filled in automatically)
#   sudo ./install.sh --AP_PORT eno1   override any role: --WAN --AP_PORT --TRUSTED_PORT --ISOLATED_PORT --MGMT
#   sudo ./install.sh --yes            don't ask
# Usually run by ../install.sh, which then installs (or upgrades) Phases 2-5.
# Run it at the CONSOLE (keyboard + monitor): networking restarts and this
# box's own Wi-Fi is turned off. Backups: /root/dazfire-backup-<timestamp>/
set -euo pipefail
cd "$(dirname "$0")"
say()  { echo; echo "== $* =="; }
fail() { echo "ERROR: $*" >&2; exit 1; }
[[ $EUID -eq 0 ]] || fail "Run as root (sudo ./install.sh)"
# On a box that already runs Dazfire, this step rewrites the firewall to the base
# ruleset. Phase 5 must re-apply its additions straight after, so only the
# top-level installer may run it there (0.10.3: running it alone dropped the
# dz_noinet / dz_untrusted sets and the enforcer reported errors).
if [[ -f /etc/systemd/system/dazfire-enforcer.service && "${DAZFIRE_TOPLEVEL:-}" != 1 ]]; then
  fail "Dazfire is already installed here. Run the top-level installer instead:
    cd $(cd .. && pwd) && sudo ./install.sh
  It rebuilds the network and then re-applies Phases 2 and 5 (rules, PIN and history are kept)."
fi

YES=0 OVR=()
while (( $# )); do
  case "$1" in
    --yes|-y) YES=1; shift ;;
    --WAN|--AP_PORT|--TRUSTED_PORT|--ISOLATED_PORT|--MGMT|--WIFI) OVR+=("$1" "${2:-}"); shift 2 ;;
    *) fail "unknown option '$1'" ;;
  esac
done
ask() { (( YES )) && return 0; local a; read -rp "$1 [Y/n] " a; [[ "${a,,}" != "n" ]]; }

say "Port plan"
ip -br link | grep -v '^lo ' || true
PLAN=$(python3 -B render.py plan "${OVR[@]}") || exit 1
eval "$PLAN"     # WAN AP_PORT TRUSTED_PORT ISOLATED_PORT MGMT WIFI VLAN_*  (validated by render.py)
GUEST="$AP_PORT.$VLAN_GUEST"
if [[ $VLAN_TRUSTED == none ]]; then TDESC="untagged        "; else TDESC="untagged + VLAN $VLAN_TRUSTED"; fi
cat <<EOF

  Internet   $WAN            -> modem / ISP router
  Wi-Fi AP   $AP_PORT        -> Linksys, ASUS, or any router in AP mode
                 $TDESC -> Trusted    10.10.10.0/24
                 VLAN $VLAN_UNTRUSTED            -> Untrusted  10.10.30.0/24
                 VLAN $VLAN_GUEST            -> Guest      10.10.40.0/24 (internet only)
  Trusted    ${TRUSTED_PORT:-(none)}        wired Trusted device
  Isolated   ${ISOLATED_PORT:-(none)}        internet only     10.10.50.0/24
  Mgmt       ${MGMT:-(none)}        SSH only          10.10.99.1
  This box's Wi-Fi: ${WIFI:-(left alone)} -> turned off
EOF
WANIP=$(ip -4 -o addr show dev "$WAN" 2>/dev/null | awk '{print $4}' | head -1)
[[ "$WANIP" != 10.10.* ]] || fail "your router gave this box $WANIP, inside Dazfire's networks (10.10.x.x). Change your router's LAN range (e.g. to 192.168.1.x) and re-run."
if [[ "$(cat "/sys/class/net/$WAN/carrier" 2>/dev/null || echo 0)" != 1 ]]; then
  echo; echo "WARNING: $WAN has no cable link. After install, this box reaches the internet through $WAN only."
  ask "Continue anyway?" || exit 1
fi
if [[ -n "${SSH_CONNECTION:-}" ]]; then
  echo; echo "WARNING: you're connected over SSH. Networking restarts and Wi-Fi turns off, so this session will"
  echo "probably drop. Prefer the console. (Over the Mgmt port, reconnect to 10.10.99.1 afterwards.)"
  ask "Continue anyway?" || exit 1
fi
echo
ask "Install with this layout?" || exit 1

say "Installing packages (uses the current connection)"
apt-get update
DEBIAN_FRONTEND=noninteractive apt-get install -y \
  nftables kea-dhcp4-server unbound python3 tcpdump curl dnsutils bridge-utils vlan ethtool

say "Building and checking the configs"
STAGE=$(mktemp -d)
python3 -B render.py render "$STAGE" "${OVR[@]}"
nft -c -f "$STAGE/nftables.conf"
ifquery -i "$STAGE/interfaces" --list >/dev/null
# Kea refuses to check a config before its interfaces exist: check it in a throwaway
# network namespace with stand-ins, as _kea (AppArmor: files under /etc/kea only)
KEA_USER=_kea
id "$KEA_USER" >/dev/null 2>&1 || KEA_USER=root
KEA_NEW=/etc/kea/kea-dhcp4.conf.dazfire-new
install -m 0640 -o root -g "$KEA_USER" "$STAGE/kea-dhcp4.conf" "$KEA_NEW"
ip netns del dzkeacheck 2>/dev/null || true
ip netns add dzkeacheck
standin() { ip -n dzkeacheck link add "$1" type bridge; ip -n dzkeacheck addr add "$2" dev "$1"; }
standin br-trusted 10.10.10.1/24; standin br-untrusted 10.10.30.1/24; standin "$GUEST" 10.10.40.1/24
[[ -n "$ISOLATED_PORT" ]] && standin "$ISOLATED_PORT" 10.10.50.1/24
[[ -n "$MGMT" ]] && standin "$MGMT" 10.10.99.1/24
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
for f in /etc/network/interfaces /etc/nftables.conf /etc/kea/kea-dhcp4.conf \
         /etc/unbound/unbound.conf.d/dazfire.conf /etc/sysctl.d/99-dazfire.conf /etc/dhcp/dhclient.conf \
         /usr/local/sbin/dazfire-dhcp-watch; do
  backup "$f"
done
chmod -R go-rwx "$BK"     # the old interfaces file may hold a Wi-Fi password
echo "Backup: $BK"
# An upgrade replaces the firewall rules: Phase 4/5 additions are re-applied by ../install.sh
echo "$BK" > /root/.dazfire-last-phase1-backup

say "Installing configs"
install -m 0644 "$STAGE/interfaces" /etc/network/interfaces.dazfire
install -m 0755 "$STAGE/nftables.conf" /etc/nftables.conf
install -m 0640 -o root -g "$KEA_USER" "$STAGE/kea-dhcp4.conf" /etc/kea/kea-dhcp4.conf
install -D -m 0644 "$STAGE/unbound-dazfire.conf" /etc/unbound/unbound.conf.d/dazfire.conf
for f in /etc/sysctl.d/99-dazfire.conf /etc/systemd/system/dazfire-blocklist.service \
         /etc/systemd/system/dazfire-blocklist.timer /etc/systemd/system/dazfire-dhcp-watch.service; do
  install -D -m 0644 ".$f" "$f"
done
install -m 0755 usr/local/sbin/dazfire-blocklist-update /usr/local/sbin/dazfire-blocklist-update
install -m 0755 usr/local/sbin/dazfire-dhcp-watch /usr/local/sbin/dazfire-dhcp-watch
install -m 0755 usr/local/sbin/dazfire-check-ap /usr/local/sbin/dazfire-check-ap
grep -q 'supersede domain-name-servers 127.0.0.1' /etc/dhcp/dhclient.conf 2>/dev/null \
  || cat etc/dhcp/dhclient.conf.append >> /etc/dhcp/dhclient.conf
echo 8021q > /etc/modules-load.d/dazfire.conf
modprobe 8021q
unbound-checkconf

say "Applying firewall and kernel settings"
sysctl --system >/dev/null
systemctl enable nftables >/dev/null
systemctl restart nftables    # shows "active (exited)" when healthy

say "Switching networking"
for w in $WIFI; do
  ip link show "$w" >/dev/null 2>&1 || continue
  ifdown "$w" 2>/dev/null || true
  ip link set "$w" down || true
  pkill -f "wpa_supplicant.*$w" 2>/dev/null || true
  # A firewall must not keep a side door onto another network: keep Wi-Fi off for good
  mod=$(basename "$(readlink -f "/sys/class/net/$w/device/driver/module" 2>/dev/null)" 2>/dev/null || true)
  if [[ -n "$mod" && "$mod" != "." && "$mod" != "module" ]]; then
    { echo "# Dazfire: this box's Wi-Fi stays off (the access point handles Wi-Fi)"
      echo "blacklist $mod"
      [[ "$mod" == iwlwifi ]] && echo "blacklist iwlmvm" && echo "blacklist iwldvm"
    } > /etc/modprobe.d/dazfire-no-wifi.conf
  fi
  echo "  $w turned off${mod:+ (driver $mod blocked at boot)}"
done
# Take the OLD layout down with the OLD file (an upgrade moves ports between bridges),
# then bring the new one up.
ifdown -a --exclude=lo 2>/dev/null || true
mv /etc/network/interfaces.dazfire /etc/network/interfaces
ifup -a || true
systemctl restart networking || true
sleep 3
ip -br addr | grep -E "br-|$WAN|$AP_PORT|${ISOLATED_PORT:-^$}|${MGMT:-^$}" || true

say "Starting DNS and DHCP"
systemctl enable --now unbound >/dev/null
systemctl restart unbound
systemctl enable --now kea-dhcp4-server >/dev/null
systemctl restart kea-dhcp4-server
echo "nameserver 127.0.0.1" > /etc/resolv.conf
systemctl daemon-reload
systemctl enable --now dazfire-blocklist.timer >/dev/null
systemctl enable dazfire-dhcp-watch >/dev/null
systemctl restart dazfire-dhcp-watch      # restarts Kea when a zone's port comes up later
/usr/local/sbin/dazfire-blocklist-update || echo "WARN: blocklist download failed (is $WAN cabled?), continuing"
rm -rf "$STAGE"

say "Status"
for s in nftables unbound kea-dhcp4-server dazfire-dhcp-watch; do printf '  %-18s %s\n' "$s" "$(systemctl is-active "$s")"; done
printf '  %-18s %s\n' "firewall rules" "$(nft list chain inet filter forward >/dev/null 2>&1 && echo loaded || echo MISSING)"
printf '  %-18s %s\n' "WAN address" "$(ip -4 -br addr show "$WAN" | awk '{print $3}')"
printf '  %-18s %s\n' "internet" "$(curl -s -m 8 -o /dev/null -w '%{http_code}' https://deb.debian.org/ || echo none)"
echo
echo "Network done. SSH:  ssh <you>@10.10.10.1  (Trusted)${MGMT:+   or  ssh <you>@10.10.99.1  (Mgmt port $MGMT)}"
