#!/usr/bin/env bash
# Dazfire SIMPLE MODE: one command, one box, any Wi-Fi router.
#
#   sudo ./install.sh                 full install (network + Phases 2-5), about 30-45 min
#   sudo ./install.sh --network-only  just the firewall/DHCP/DNS part (Phase 1)
#   sudo ./install.sh --wan eno2      choose the internet port yourself
#   ./install.sh --render-only DIR --wan IF --lan "IF IF"   write the configs to DIR, change nothing
#
# Before you start: plug ONE port of this box into your current router, so it
# has internet. That port becomes the internet (WAN) port; every other wired
# port becomes the home network. Run this at the CONSOLE (keyboard + monitor):
# networking restarts and the box's own Wi-Fi is turned off.
# Anything replaced is backed up to /root/dazfire-backup-<timestamp>/
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
KIT="$(dirname "$HERE")"
P1="$KIT/phase1-hw"          # shared Phase 1 pieces (DNS blocklist, DHCP watcher, sysctl)
SYS="${DZ_SYSFS:-/sys/class/net}"
say()  { echo; echo "== $* =="; }
fail() { echo "ERROR: $*" >&2; exit 1; }

WAN="" LAN_PORTS="" NETWORK_ONLY=0 RENDER_DIR="" YES=0
while (( $# )); do
  case "$1" in
    --wan) WAN="${2:-}"; shift 2 ;;
    --lan) LAN_PORTS="${2:-}"; shift 2 ;;
    --network-only) NETWORK_ONLY=1; shift ;;
    --render-only) RENDER_DIR="${2:-}"; shift 2 ;;
    --yes|-y) YES=1; shift ;;
    -h|--help) sed -n '2,14p' "$0"; exit 0 ;;
    *) fail "unknown option '$1' (try --help)" ;;
  esac
done
[[ -n "$RENDER_DIR" || $EUID -eq 0 ]] || fail "Run as root:  sudo ./install.sh"
ask() {   # ask "question" -> 0 for yes (default yes)
  (( YES )) && return 0
  local a; read -rp "$1 [Y/n] " a; [[ "${a,,}" != "n" ]]
}

# ------------------------------------------------------------- find the ports
# Physical Ethernet ports only (no Wi-Fi, bridges, VLANs, VPNs or docker)
wired_ports() {
  local p n
  for p in "$SYS"/*; do
    n=${p##*/}
    [[ -e "$p/device" ]] || continue
    [[ -d "$p/wireless" || -e "$p/phy80211" ]] && continue
    [[ "$(cat "$p/type" 2>/dev/null)" == 1 ]] || continue
    echo "$n"
  done
}
wifi_ports() {
  local p
  for p in "$SYS"/*; do [[ -d "$p/wireless" || -e "$p/phy80211" ]] && echo "${p##*/}"; done; true
}
has_link() { [[ "$(cat "$SYS/$1/carrier" 2>/dev/null)" == 1 ]]; }
valid_if() { [[ "$1" =~ ^[a-zA-Z0-9._-]{1,15}$ ]]; }

mapfile -t WIRED < <(wired_ports)
if [[ -z "$RENDER_DIR" ]]; then
  (( ${#WIRED[@]} >= 2 )) || fail "need at least 2 wired Ethernet ports (found: ${WIRED[*]:-none}). One goes to the internet, one to your home network."
fi

if [[ -z "$WAN" ]]; then
  # 1. the port this box uses for the internet right now
  DEF=$(ip -4 route show default 2>/dev/null | awk '{for (i=1;i<NF;i++) if ($i=="dev") {print $(i+1); exit}}')
  for w in "${WIRED[@]}"; do [[ "$w" == "$DEF" ]] && WAN=$w; done
  # 2. otherwise (e.g. it's on Wi-Fi now): the only wired port with a cable in it
  if [[ -z "$WAN" ]]; then
    linked=(); for w in "${WIRED[@]}"; do has_link "$w" && linked+=("$w"); done
    if (( ${#linked[@]} == 1 )); then
      WAN=${linked[0]}
    else
      echo "Wired ports: ${WIRED[*]}"
      echo "Ports with a cable plugged in: ${linked[*]:-none}"
      fail "can't tell which port is the internet port. Plug ONLY that port into your router and re-run, or run:  sudo ./install.sh --wan <port>"
    fi
  fi
fi
valid_if "$WAN" || fail "bad interface name '$WAN'"
if [[ -z "$LAN_PORTS" ]]; then
  for w in "${WIRED[@]}"; do [[ "$w" != "$WAN" ]] && LAN_PORTS+="${LAN_PORTS:+ }$w"; done
fi
[[ -n "$LAN_PORTS" ]] || fail "no wired port left for the home network (WAN is $WAN)"
for p in $LAN_PORTS; do
  valid_if "$p" || fail "bad interface name '$p'"
  [[ "$p" != "$WAN" ]] || fail "$p can't be both the internet port and a home-network port"
done

# ------------------------------------------------------------- render
render_all() {   # $1 = output directory
  local out=$1 f
  mkdir -p "$out"
  for f in interfaces nftables.conf kea-dhcp4.conf; do
    sed -e "s/@WAN@/$WAN/g" -e "s/@LAN_PORTS@/$LAN_PORTS/g" "$HERE/templates/$f" > "$out/$f"
    ! grep -n '@[A-Z_]*@' "$out/$f" || fail "unrendered placeholder in $f"
  done
  cp "$HERE/templates/unbound-dazfire.conf" "$out/unbound-dazfire.conf"
}
if [[ -n "$RENDER_DIR" ]]; then
  render_all "$RENDER_DIR"
  echo "Rendered for WAN=$WAN LAN=\"$LAN_PORTS\" into $RENDER_DIR"
  exit 0
fi

cat <<EOF

  Dazfire simple mode
  -------------------
  Internet (WAN) port : $WAN   -> your modem or ISP router
  Home network ports  : $LAN_PORTS
                        -> your Wi-Fi router in access-point mode, a switch, or a PC
  Home network        : 10.10.10.0/24, Dazfire at 10.10.10.1
  Dashboard (later)   : http://dazfire.home:8080
EOF
mapfile -t WIFI < <(wifi_ports)
WANIP=$(ip -4 -o addr show dev "$WAN" 2>/dev/null | awk '{print $4}' | head -1)
if [[ "$WANIP" == 10.10.10.* ]]; then
  fail "your current router gave this box $WANIP, which is inside Dazfire's home network (10.10.10.0/24). Change your router's LAN range (e.g. to 192.168.1.x) and re-run."
fi
if ! has_link "$WAN"; then
  echo; echo "WARNING: $WAN has no cable link. Plug it into your router: after install, the box reaches the internet through $WAN only."
  ask "Continue anyway?" || exit 1
fi
if [[ -n "${SSH_CONNECTION:-}" ]]; then
  echo; echo "WARNING: you're connected over SSH. Networking restarts and the box's Wi-Fi turns off, so this session will likely drop. Use the console."
  ask "Continue anyway?" || exit 1
fi
echo
ask "Install with this layout?" || exit 1

# ------------------------------------------------------------- Phase 1 (network)
say "Installing packages (uses the current connection)"
apt-get update
DEBIAN_FRONTEND=noninteractive apt-get install -y \
  nftables kea-dhcp4-server unbound python3 tcpdump curl dnsutils bridge-utils ethtool

say "Building and checking the configs"
STAGE=$(mktemp -d)
render_all "$STAGE"
nft -c -f "$STAGE/nftables.conf"
ifquery -i "$STAGE/interfaces" --list >/dev/null
# Kea refuses to check a config before its bridge exists: check it in a throwaway
# network namespace with a stand-in br-lan, as _kea (AppArmor: files under /etc/kea only)
KEA_USER=_kea
id "$KEA_USER" >/dev/null 2>&1 || KEA_USER=root
KEA_NEW=/etc/kea/kea-dhcp4.conf.dazfire-new
install -m 0640 -o root -g "$KEA_USER" "$STAGE/kea-dhcp4.conf" "$KEA_NEW"
ip netns del dzkeacheck 2>/dev/null || true
ip netns add dzkeacheck
ip -n dzkeacheck link add br-lan type bridge
ip -n dzkeacheck addr add 10.10.10.1/24 dev br-lan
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
         /etc/unbound/unbound.conf.d/dazfire.conf /etc/sysctl.d/99-dazfire.conf /etc/dhcp/dhclient.conf; do
  backup "$f"
done
chmod -R go-rwx "$BK"     # the old interfaces file may hold a Wi-Fi password
echo "Backup: $BK"

say "Installing configs"
install -m 0644 "$STAGE/interfaces" /etc/network/interfaces.dazfire
install -m 0755 "$STAGE/nftables.conf" /etc/nftables.conf
install -m 0640 -o root -g "$KEA_USER" "$STAGE/kea-dhcp4.conf" /etc/kea/kea-dhcp4.conf
install -D -m 0644 "$STAGE/unbound-dazfire.conf" /etc/unbound/unbound.conf.d/dazfire.conf
for f in /etc/sysctl.d/99-dazfire.conf /etc/systemd/system/dazfire-blocklist.service \
         /etc/systemd/system/dazfire-blocklist.timer /etc/systemd/system/dazfire-dhcp-watch.service; do
  install -D -m 0644 "$P1$f" "$f"
done
install -m 0755 "$P1/usr/local/sbin/dazfire-blocklist-update" /usr/local/sbin/dazfire-blocklist-update
install -m 0755 "$P1/usr/local/sbin/dazfire-dhcp-watch" /usr/local/sbin/dazfire-dhcp-watch
grep -q 'supersede domain-name-servers 127.0.0.1' /etc/dhcp/dhclient.conf 2>/dev/null \
  || cat "$P1/etc/dhcp/dhclient.conf.append" >> /etc/dhcp/dhclient.conf
unbound-checkconf

say "Turning on the firewall"
sysctl --system >/dev/null
systemctl enable nftables >/dev/null
systemctl restart nftables

say "Switching networking"
for w in "${WIFI[@]}"; do
  ifdown "$w" 2>/dev/null || true
  ip link set "$w" down || true
  pkill -f "wpa_supplicant.*$w" 2>/dev/null || true
  # A firewall must not keep a side door onto another network: keep Wi-Fi off for good
  mod=$(basename "$(readlink -f "$SYS/$w/device/driver/module" 2>/dev/null)" 2>/dev/null || true)
  if [[ -n "$mod" && "$mod" != "." && "$mod" != "module" ]]; then
    { echo "# Dazfire: this box's Wi-Fi stays off (your Wi-Fi router handles Wi-Fi)"
      echo "blacklist $mod"
      [[ "$mod" == iwlwifi ]] && echo "blacklist iwlmvm" && echo "blacklist iwldvm"
    } > /etc/modprobe.d/dazfire-no-wifi.conf
  fi
  echo "  $w turned off${mod:+ (driver $mod blocked at boot)}"
done
mv /etc/network/interfaces.dazfire /etc/network/interfaces
systemctl restart networking || { ifup -a || true; }
sleep 3
ip -br addr | grep -E "br-lan|$WAN" || true

say "Starting DNS and DHCP"
systemctl enable --now unbound >/dev/null
systemctl restart unbound
systemctl enable --now kea-dhcp4-server >/dev/null
systemctl restart kea-dhcp4-server
echo "nameserver 127.0.0.1" > /etc/resolv.conf
systemctl daemon-reload
systemctl enable --now dazfire-blocklist.timer >/dev/null
systemctl enable --now dazfire-dhcp-watch >/dev/null   # restarts Kea when a LAN port comes up later
/usr/local/sbin/dazfire-blocklist-update || echo "WARN: blocklist download failed (is $WAN cabled to your router?), continuing"
rm -rf "$STAGE"

NET_OK=$(curl -s -m 8 -o /dev/null -w '%{http_code}' https://deb.debian.org/ || echo none)
for s in nftables unbound kea-dhcp4-server dazfire-dhcp-watch; do printf '  %-18s %s\n' "$s" "$(systemctl is-active "$s")"; done
printf '  %-18s %s\n' "WAN address" "$(ip -4 -br addr show "$WAN" | awk '{print $3}')" "internet" "$NET_OK"
[[ "$NET_OK" == 200 ]] || fail "no internet through $WAN. Check the cable to your router, then: sudo systemctl restart networking"

# ------------------------------------------------------------- Phases 2-5
if (( NETWORK_ONLY )); then
  echo; echo "Network part done. For the rest:  sudo ./install.sh  (it skips nothing, and is safe to re-run)"
  exit 0
fi
for p in phase2 phase3 phase4 phase5; do
  case $p in
    phase2) say "Step 2 of 5: visibility (Suricata IDS + Zeek, about 10-20 min)" ;;
    phase3) say "Step 3 of 5: the AI assistant (have your Anthropic API key ready, or press n to skip)" ;;
    phase4) say "Step 4 of 5: approvals (you'll choose an approval PIN of 6+ characters)" ;;
    phase5) say "Step 5 of 5: encrypted-DNS protection and device groups" ;;
  esac
  # the download keeps phases next to simple/; the GitHub repo names them phase2-see etc.
  dir="$KIT/$p"
  [[ -d "$dir" ]] || dir=$(ls -d "$KIT/../$p"-* 2>/dev/null | head -1)
  [[ -n "$dir" && -x "$dir/install.sh" ]] || fail "can't find the $p kit next to $HERE"
  ( cd "$dir" && ./install.sh ) || fail "$p failed. Fix the error above, then continue with:  cd $dir && sudo ./install.sh"
done

cat <<EOF

=====================================================================
  Dazfire is protecting this network (simple mode).

  1. Put your Wi-Fi router in ACCESS POINT mode (its settings call it
     "AP mode", "Access Point" or "Bridge mode"), then plug it into one
     of Dazfire's home ports: $LAN_PORTS
  2. Plug your modem (or ISP router) into Dazfire's internet port: $WAN
  3. Open http://dazfire.home:8080 on a phone or laptop on your Wi-Fi.

  New devices start as Trusted. Open a device in the dashboard and click
  "Move to Untrusted…" for cameras, plugs and other smart devices.
  Lost? Plug a laptop into any home port and browse to 10.10.10.1:8080.
=====================================================================
EOF
