#!/bin/sh
# Dazfire access-point setup for a Linksys WRT3200ACM running OpenWrt.
# Turns the router into a plain access point + VLAN switch for Dazfire:
#
#   Wi-Fi "Home"   5 GHz    -> untagged -> Dazfire Trusted  (10.10.10.0/24)
#   Wi-Fi "Things" 2.4 GHz  -> VLAN 30 -> Dazfire Untrusted (10.10.30.0/24)
#   Wi-Fi "Guest"  2.4 GHz  -> VLAN 40 -> Dazfire Guest     (10.10.40.0/24, clients isolated)
#   LAN 1, LAN 2   -> VLAN 10 (Trusted)     LAN 3, LAN 4 -> VLAN 30 (Untrusted)
#   Internet port  -> uplink to Dazfire, carries VLANs 10, 30, 40 tagged
#   The AP itself  -> 10.10.10.2 (manage it from the Trusted zone)
#
# Routing, DHCP, DNS and the firewall move to Dazfire, so this script turns
# off OpenWrt's own DHCP, DNS and firewall.
#
# Run on the router (connected to your PC by cable, NOT to Dazfire yet):
#   scp -O dazfire-ap-setup.sh root@192.168.1.1:/tmp/
#   ssh root@192.168.1.1 sh /tmp/dazfire-ap-setup.sh
# A backup of the current config is saved to /root/config-before-dazfire.tar.gz
set -eu

VLAN_TRUSTED=10
VLAN_UNTRUSTED=30
VLAN_GUEST=40
AP_IP=10.10.10.2
DAZFIRE_IP=10.10.10.1

say() { echo; echo "== $* =="; }
die() { echo "ERROR: $*" >&2; exit 1; }

say "Checks"
[ -f /etc/openwrt_release ] || die "this is not OpenWrt"
grep -qi "wrt3200acm\|wrt32x\|wrt1900\|wrt1200" /tmp/sysinfo/model 2>/dev/null \
  || echo "  note: model is '$(cat /tmp/sysinfo/model 2>/dev/null)'; written for the WRT3200ACM"
for p in lan1 lan2 lan3 lan4 wan; do
  [ -e "/sys/class/net/$p" ] || die "switch port '$p' not found (expected a DSA layout: lan1-lan4, wan)"
done
BRSEC=""
for s in $(uci -q show network | sed -n "s/^network\.\([^.]*\)=device$/\1/p"); do
  [ "$(uci -q get "network.$s.name")" = "br-lan" ] && BRSEC="$s"
done
[ -n "$BRSEC" ] || die "no br-lan device section found"
RADIO_5G=""; RADIO_2G=""; OTHER=""
for r in $(uci -q show wireless | sed -n "s/^wireless\.\([^.]*\)=wifi-device$/\1/p"); do
  b=$(uci -q get "wireless.$r.band" || true)
  if [ "$b" = "5g" ] && [ -z "$RADIO_5G" ]; then RADIO_5G=$r
  elif [ "$b" = "2g" ] && [ -z "$RADIO_2G" ]; then RADIO_2G=$r
  else OTHER="$OTHER $r"; fi
done
[ -n "$RADIO_5G" ] && [ -n "$RADIO_2G" ] || die "could not find one 5 GHz and one 2.4 GHz radio (run: uci show wireless)"
echo "  5 GHz radio: $RADIO_5G   2.4 GHz radio: $RADIO_2G   unused:${OTHER:- none}"

say "Wi-Fi names and passwords (8-63 characters)"
echo "Tip: give 'Things' the SAME name and password as your current Wi-Fi."
echo "Your cameras and door sensors then reconnect by themselves, straight into Untrusted."
ask() {  # ask VAR "prompt" secret?
  while :; do
    if [ "${3:-}" = secret ]; then
      printf '%s' "$2"; stty -echo 2>/dev/null || true; read -r v; stty echo 2>/dev/null || true; echo
    else printf '%s' "$2"; read -r v; fi
    if [ "${3:-}" = secret ]; then
      len=${#v}; [ "$len" -ge 8 ] && [ "$len" -le 63 ] && break; echo "  must be 8-63 characters"
    else
      [ -n "$v" ] && [ ${#v} -le 32 ] && break; echo "  must be 1-32 characters"
    fi
  done
  eval "$1=\$v"
}
ask HOME_SSID   "Home network name (5 GHz, Trusted): "
ask HOME_KEY    "Home password: " secret
ask THINGS_SSID "Things network name (2.4 GHz, Untrusted): "
ask THINGS_KEY  "Things password: " secret
ask GUEST_SSID  "Guest network name (2.4 GHz, internet only): "
ask GUEST_KEY   "Guest password: " secret
printf 'Wi-Fi country code [US]: '; read -r CC; CC=${CC:-US}
echo "$CC" | grep -qE '^[A-Z]{2}$' || die "country code must be two letters, e.g. US"

cat <<EOF

  Home   "$HOME_SSID"   5 GHz   -> untagged  (Trusted)
  Things "$THINGS_SSID" 2.4 GHz -> VLAN $VLAN_UNTRUSTED  (Untrusted)
  Guest  "$GUEST_SSID"  2.4 GHz -> VLAN $VLAN_GUEST  (Guest, clients isolated)
  LAN 1-2 Trusted, LAN 3-4 Untrusted, Internet port = uplink to Dazfire
  This AP will move to $AP_IP: you lose this connection when it reboots.
EOF
printf 'Apply? [y/N] '; read -r ok; [ "$ok" = y ] || [ "$ok" = Y ] || die "nothing changed"

say "Backup"
sysupgrade -b /root/config-before-dazfire.tar.gz >/dev/null 2>&1 || tar czf /root/config-before-dazfire.tar.gz /etc/config
echo "  /root/config-before-dazfire.tar.gz (restore: sysupgrade -r <file>)"

say "Switch ports and VLANs"
uci -q delete "network.$BRSEC.ports" || true
for p in lan1 lan2 lan3 lan4 wan; do uci add_list "network.$BRSEC.ports=$p"; done
for s in $(uci -q show network | sed -n "s/^network\.\([^.]*\)=bridge-vlan$/\1/p"); do uci delete "network.$s"; done
add_vlan() {  # vid ports...
  vid=$1; shift
  s=$(uci add network bridge-vlan)
  uci set "network.$s.device=br-lan"
  uci set "network.$s.vlan=$vid"
  for p in "$@"; do uci add_list "network.$s.ports=$p"; done
}
add_vlan "$VLAN_TRUSTED"   lan1:u* lan2:u* wan:u*     # Trusted leaves untagged (Dazfire 0.10.2+)
add_vlan "$VLAN_UNTRUSTED" lan3:u* lan4:u* wan:t
add_vlan "$VLAN_GUEST"     wan:t

say "Interfaces"
for i in lan wan wan6 trusted untrusted guestnet; do uci -q delete "network.$i" || true; done
uci set network.trusted=interface
uci set network.trusted.device="br-lan.$VLAN_TRUSTED"
uci set network.trusted.proto=static
uci set network.trusted.ipaddr="$AP_IP"
uci set network.trusted.netmask=255.255.255.0
uci set network.trusted.gateway="$DAZFIRE_IP"
uci add_list network.trusted.dns="$DAZFIRE_IP"
uci set network.untrusted=interface
uci set network.untrusted.device="br-lan.$VLAN_UNTRUSTED"
uci set network.untrusted.proto=none
uci set network.guestnet=interface
uci set network.guestnet.device="br-lan.$VLAN_GUEST"
uci set network.guestnet.proto=none

say "Wi-Fi"
for s in $(uci -q show wireless | sed -n "s/^wireless\.\([^.]*\)=wifi-iface$/\1/p"); do uci delete "wireless.$s"; done
add_ssid() {  # radio network ssid key isolate
  s=$(uci add wireless wifi-iface)
  uci set "wireless.$s.device=$1"
  uci set "wireless.$s.mode=ap"
  uci set "wireless.$s.network=$2"
  uci set "wireless.$s.ssid=$3"
  uci set "wireless.$s.encryption=psk2+ccmp"   # WPA3 is not available on this chip's driver
  uci set "wireless.$s.key=$4"
  uci set "wireless.$s.isolate=$5"
}
uci set "wireless.$RADIO_5G.disabled=0"; uci set "wireless.$RADIO_5G.country=$CC"
uci set "wireless.$RADIO_2G.disabled=0"; uci set "wireless.$RADIO_2G.country=$CC"
for r in $OTHER; do uci set "wireless.$r.disabled=1"; done
add_ssid "$RADIO_5G" trusted   "$HOME_SSID"   "$HOME_KEY"   0
add_ssid "$RADIO_2G" untrusted "$THINGS_SSID" "$THINGS_KEY" 0
add_ssid "$RADIO_2G" guestnet  "$GUEST_SSID"  "$GUEST_KEY"  1

say "Turning off OpenWrt's own DHCP, DNS and firewall (Dazfire does these)"
for svc in dnsmasq odhcpd firewall; do
  [ -x "/etc/init.d/$svc" ] && { /etc/init.d/$svc disable; echo "  $svc disabled"; } || true
done

say "Admin access hardening"
uci set dropbear.@dropbear[0].Interface=trusted 2>/dev/null || true
uci set uhttpd.main.listen_http="$AP_IP:80" 2>/dev/null || true
uci -q delete uhttpd.main.listen_https || true
uci set system.@system[0].hostname=dazfire-ap

uci commit
echo
echo "Done. Rebooting in 5 seconds. Then:"
echo "  1. Cable the Internet port to Dazfire's trunk port (enp2s0f2)."
echo "  2. From a Trusted device, the AP is at http://$AP_IP (or ssh root@$AP_IP)."
sleep 5
reboot
