#!/usr/bin/env bash
# Dazfire: install or upgrade everything with one command.
#   sudo ./install.sh            fresh box: network, then Phases 2-5 (about 45 min)
#                                existing Dazfire: new network layout, then re-applies
#                                Phase 2 capture and Phase 5 (rules, PIN, history kept)
# Options are passed to phase1/install.sh (e.g. --AP_PORT eno1, --yes).
# Run at the CONSOLE (keyboard + monitor), or over the Mgmt port.
set -euo pipefail
KIT="$(cd "$(dirname "$0")" && pwd)"
say()  { echo; echo "== $* =="; }
fail() { echo "ERROR: $*" >&2; exit 1; }
[[ $EUID -eq 0 ]] || fail "Run as root:  sudo ./install.sh"

UPGRADE=0
[[ -f /etc/systemd/system/dazfire-enforcer.service ]] && UPGRADE=1

if (( UPGRADE )); then
  say "Existing Dazfire found: upgrading (your rules, PIN, API key and history are kept)"
else
  say "Step 1 of 5: the network"
fi
DAZFIRE_TOPLEVEL=1 "$KIT/phase1/install.sh" "$@" || fail "network step failed; nothing after it was changed"

run() {  # run <phase folder> <script>
  # the download keeps phaseN/ next to this file; the GitHub repo names them ../phase2-see etc.
  local dir="$KIT/$1"
  [[ -d "$dir" ]] || dir=$(ls -d "$KIT/../$1"-* 2>/dev/null | head -1)
  [[ -n "$dir" && -x "$dir/$2" ]] || fail "can't find $1/$2 next to $KIT"
  ( cd "$dir" && "./$2" ) || fail "$1/$2 failed. Fix the error above, then continue with:  cd $dir && sudo ./$2"
}
if (( UPGRADE )); then
  say "Re-applying packet capture for the new zones"
  run phase2 capture.sh
  say "Re-applying Phase 5 (firewall additions, DoH protection, device groups)"
  run phase5 install.sh
else
  say "Step 2 of 5: visibility (Suricata IDS + Zeek, about 10-20 min)";         run phase2 install.sh
  say "Step 3 of 5: the AI assistant (have your Anthropic API key ready, or n)"; run phase3 install.sh
  say "Step 4 of 5: approvals (you'll choose an approval PIN of 6+ characters)"; run phase4 install.sh
  say "Step 5 of 5: encrypted-DNS protection and device groups";               run phase5 install.sh
fi

cat <<'EOT'

=====================================================================
  Dazfire is protecting this network.

  Wi-Fi: plug your access point into the AP port.
   - Any Wi-Fi router in AP mode works: everything joins Trusted, and you
     sort devices with "Move to Untrusted..." in the dashboard.
   - A VLAN access point (Linksys with OpenWrt, ASUS ExpertWiFi) adds
     separate Untrusted and Guest Wi-Fi. Check what it sends with:
         sudo dazfire-check-ap
  Dashboard: http://dazfire.home:8080 from a Trusted device.
=====================================================================
EOT
