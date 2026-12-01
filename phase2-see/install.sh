#!/usr/bin/env bash
# Dazfire Phase 2 installer — Visibility (Suricata + Zeek + Dazfire core)
# Run as root on dazfire-fw, from inside the unpacked folder:  sudo ./install.sh
# Safe to re-run. Backs up anything it replaces to /root/dazfire-backup-<timestamp>/

set -euo pipefail
cd "$(dirname "$0")"

[[ $EUID -eq 0 ]] || { echo "Run as root (sudo ./install.sh)"; exit 1; }
say()  { echo; echo "== $* =="; }
fail() { echo "ERROR: $*" >&2; exit 1; }

# ---------------------------------------------------------------- preflight
say "Preflight"
[[ -f /etc/nftables.conf ]] || fail "Phase 1 not installed (/etc/nftables.conf missing)"
LAN=$(sed -nE 's/^define LAN *= *"([^"]+)".*/\1/p' /etc/nftables.conf)
IOT=$(sed -nE 's/^define IOT *= *"([^"]+)".*/\1/p' /etc/nftables.conf)
[[ -n "$LAN" ]] || fail "could not read the LAN interface name from /etc/nftables.conf"
ip link show "$LAN" >/dev/null 2>&1 || fail "interface $LAN not found"
# Simple mode has one flat network: no IoT interface, so one capture point
if [[ -n "$IOT" ]]; then
  ip link show "$IOT" >/dev/null 2>&1 || fail "interface $IOT not found"
  echo "Monitoring interfaces: LAN=$LAN  IoT=$IOT (read from /etc/nftables.conf)"
else
  echo "Monitoring interface: LAN=$LAN (simple mode: one network; read from /etc/nftables.conf)"
fi

MEM_MB=$(( $(awk '/MemTotal/{print $2}' /proc/meminfo) / 1024 ))
echo "RAM: ${MEM_MB} MB"
if (( MEM_MB < 5500 )); then
  echo "WARNING: Suricata + Zeek want ~6-8 GB. Power off the VM and raise its memory first."
  read -rp "Continue anyway? [y/N] " ok; [[ "${ok,,}" == "y" ]] || exit 1
fi

BK="/root/dazfire-backup-$(date +%Y%m%d-%H%M%S)"
mkdir -p "$BK"
backup() { if [[ -e "$1" ]]; then mkdir -p "$BK$(dirname "$1")"; cp -a "$1" "$BK$1"; fi; }
WAN=$(sed -nE 's/^define WAN *= *"([^"]+)".*/\1/p' /etc/nftables.conf)
ROUTER_MACS=$(for i in $WAN $LAN $IOT; do cat "/sys/class/net/$i/address"; done | paste -sd, -)
# __IOT__ lines (and the Zeek IoT worker) are dropped when there is no IoT interface
sub()    {
  if [[ -n "$IOT" ]]; then
    sed -e "s/__LAN__/$LAN/g" -e "s/__IOT__/$IOT/g" -e "s/__ROUTER_MACS__/$ROUTER_MACS/g" "$1"
  else
    sed -e '/^\[worker-iot\]/,/^interface=__IOT__/d' -e '/__IOT__ gro off/d' \
        -e "s/__LAN__/$LAN/g" -e "s/^iot_if = __IOT__/iot_if =/" -e "s/__ROUTER_MACS__/$ROUTER_MACS/g" "$1"
  fi
}
put()    { backup "$1"; install -D -m "${2:-0644}" /dev/stdin "$1"; }  # stdin -> file [mode]

# ---------------------------------------------------------------- packages
say "Installing packages (Suricata, tools)"
apt-get update
DEBIAN_FRONTEND=noninteractive apt-get install -y \
  suricata suricata-update jq ethtool curl gnupg ca-certificates python3

say "Installing Zeek (official packages from the openSUSE Build Service)"
if [[ ! -x /opt/zeek/bin/zeekctl ]]; then
  install -d -m 0755 /etc/apt/keyrings
  curl -fsSL https://download.opensuse.org/repositories/security:zeek/Debian_13/Release.key \
    | gpg --dearmor --yes -o /etc/apt/keyrings/security_zeek.gpg
  echo "deb [signed-by=/etc/apt/keyrings/security_zeek.gpg] https://download.opensuse.org/repositories/security:/zeek/Debian_13/ /" \
    > /etc/apt/sources.list.d/security_zeek.list
  apt-get update
  installed=""
  for pkg in zeek-8.0 zeek-lts zeek; do
    if apt-cache show "$pkg" >/dev/null 2>&1; then
      echo "Installing $pkg"
      DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "$pkg" && { installed=$pkg; break; }
    fi
  done
  [[ -n "$installed" ]] || fail "no Zeek package found in the repository"
fi
[[ -x /opt/zeek/bin/zeekctl ]] || fail "Zeek install failed (/opt/zeek/bin/zeekctl missing)"
/opt/zeek/bin/zeek --version

# ---------------------------------------------------------------- NIC offloads
say "Disabling NIC offloads on $LAN ${IOT:+/ $IOT} (accurate packet capture)"
sub etc/systemd/system/dazfire-nic-offload.service | put /etc/systemd/system/dazfire-nic-offload.service
systemctl daemon-reload
systemctl enable --now dazfire-nic-offload.service
systemctl restart dazfire-nic-offload.service

# ---------------------------------------------------------------- Suricata
say "Configuring Suricata (IDS mode)"
CFG=/etc/suricata/suricata.yaml
DUMP=$(suricata --dump-config -c "$CFG" 2>/dev/null)
grep -q '^outputs.1 = eve-log$'  <<<"$DUMP" || fail "unexpected suricata.yaml layout (outputs.1 is not eve-log)"
if [[ -n "$IOT" ]]; then
  grep -q '^af-packet.1 = interface$' <<<"$DUMP" || fail "unexpected suricata.yaml layout (no second af-packet entry)"
  SURI_SET=(
    --set "af-packet.0.interface=$LAN"
    --set "af-packet.1.interface=$IOT"
    --set "af-packet.1.cluster-id=98"
    --set "af-packet.1.cluster-type=cluster_flow"
    --set "af-packet.1.defrag=yes"
    --set "outputs.1.eve-log.community-id=true"
    --set "vars.address-groups.HOME_NET=[10.10.10.0/24,10.10.30.0/24]"
  )
else
  # Simple mode: capture on the one LAN bridge (the second af-packet entry
  # stays Suricata's "default" template, which captures nothing by itself)
  SURI_SET=(
    --set "af-packet.0.interface=$LAN"
    --set "outputs.1.eve-log.community-id=true"
    --set "vars.address-groups.HOME_NET=[10.10.10.0/24]"
  )
fi
{
  echo "# Generated by Dazfire Phase 2 install.sh — overrides suricata.yaml at startup"
  echo "[Service]"
  echo "ExecStart="
  echo "ExecStart=/usr/bin/suricata -D --af-packet -c $CFG --pidfile /run/suricata.pid ${SURI_SET[*]}"
} | put /etc/systemd/system/suricata.service.d/dazfire.conf

put /etc/suricata/rules/dazfire.rules < etc/suricata/rules/dazfire.rules
put /etc/systemd/system/suricata-update.service < etc/systemd/system/suricata-update.service
put /etc/systemd/system/suricata-update.timer   < etc/systemd/system/suricata-update.timer

echo "Downloading rules (Emerging Threats Open + Dazfire local rules)..."
if ! suricata-update --local /etc/suricata/rules/dazfire.rules; then
  echo "WARNING: rule download failed; continuing with Dazfire local rules only"
  install -D -m 0644 /etc/suricata/rules/dazfire.rules /var/lib/suricata/rules/suricata.rules
fi

echo "Validating Suricata configuration..."
suricata -T -c "$CFG" "${SURI_SET[@]}" || fail "suricata -T failed"

systemctl daemon-reload
systemctl enable suricata suricata-update.timer
systemctl restart suricata
systemctl start suricata-update.timer

# ---------------------------------------------------------------- Zeek
say "Configuring Zeek"
Z=/opt/zeek
sub zeek/node.cfg | put $Z/etc/node.cfg
put $Z/etc/networks.cfg < zeek/networks.cfg
backup $Z/etc/zeekctl.cfg
sed -i -E 's/^LogExpireInterval *=.*/LogExpireInterval = 7day/; s/^SendMail *=.*/SendMail =/' $Z/etc/zeekctl.cfg

# Only @load scripts that exist in this Zeek version
SITE=$Z/share/zeek/site
{
  echo "##! Dazfire additions (generated by install.sh)"
  while IFS= read -r line; do
    if [[ "$line" =~ ^@load[[:space:]]+(.+)$ ]]; then
      script="${BASH_REMATCH[1]}"
      if [[ -f "$Z/share/zeek/$script.zeek" || -d "$Z/share/zeek/$script" ]]; then
        echo "$line"
      else
        echo "# skipped (not in this Zeek version): $line"
        echo "  NOTE: $script not available, skipped" >&2
      fi
    elif [[ ! "$line" =~ ^##! ]]; then
      echo "$line"
    fi
  done < zeek/dazfire-local.zeek
} | put $SITE/dazfire-local.zeek
backup $SITE/local.zeek
grep -q '^@load dazfire-local' $SITE/local.zeek || printf '\n# Dazfire\n@load dazfire-local\n' >> $SITE/local.zeek

echo "Checking Zeek configuration..."
$Z/bin/zeekctl check || fail "zeekctl check failed (see errors above)"

put /etc/systemd/system/zeek.service         < etc/systemd/system/zeek.service
put /etc/systemd/system/zeekctl-cron.service < etc/systemd/system/zeekctl-cron.service
put /etc/systemd/system/zeekctl-cron.timer   < etc/systemd/system/zeekctl-cron.timer
systemctl daemon-reload
systemctl enable zeek zeekctl-cron.timer
systemctl restart zeek
systemctl start zeekctl-cron.timer

# ---------------------------------------------------------------- Dazfire core
say "Installing Dazfire core"
id dazfire >/dev/null 2>&1 || useradd --system --no-create-home --home-dir /nonexistent \
                                      --shell /usr/sbin/nologin dazfire
backup /opt/dazfire
rm -rf /opt/dazfire/dazfire /opt/dazfire/tests
install -d -m 0755 /opt/dazfire
cp -r opt/dazfire/dazfire opt/dazfire/tests /opt/dazfire/
find /opt/dazfire -name '__pycache__' -prune -exec rm -rf {} +
chown -R root:root /opt/dazfire
find /opt/dazfire -type d -exec chmod 0755 {} +
find /opt/dazfire -type f -exec chmod 0644 {} +

echo "Running Dazfire tests..."
( cd /opt/dazfire && python3 -B -m unittest discover -s tests -t . 2>&1 | grep -v -E 'ResourceWarning|if method' ) \
  || fail "Dazfire tests failed"

sub etc/dazfire/dazfire.conf | put /etc/dazfire/dazfire.conf
install -d -m 2750 -o root -g dazfire /var/lib/dazfire   # setgid: DB inherits group dazfire
put /etc/systemd/system/dazfire-collector.service < etc/systemd/system/dazfire-collector.service
put /etc/systemd/system/dazfire-web.service       < etc/systemd/system/dazfire-web.service
systemctl daemon-reload
systemctl enable dazfire-collector dazfire-web
systemctl restart dazfire-collector
for _ in $(seq 1 20); do [[ -f /var/lib/dazfire/dazfire.db ]] && break; sleep 1; done
[[ -f /var/lib/dazfire/dazfire.db ]] || fail "collector did not create its database (journalctl -u dazfire-collector)"
systemctl restart dazfire-web

# ---------------------------------------------------------------- every zone
say "Packet capture for every monitored zone (Trusted, Untrusted, Isolated)"
./capture.sh || fail "capture.sh failed (see above)"

# ---------------------------------------------------------------- firewall
say "Allowing the dashboard (TCP 8080) from the LAN only"
backup /etc/nftables.conf
if ! grep -q 'tcp dport 8080' /etc/nftables.conf; then
  sed -i '/iifname \$LAN tcp dport 22 accept/a\        iifname $LAN tcp dport 8080 accept   # Dazfire dashboard (LAN only)' /etc/nftables.conf
fi
nft -c -f /etc/nftables.conf || fail "nftables check failed; restore from $BK/etc/nftables.conf"
systemctl restart nftables

# ---------------------------------------------------------------- summary
say "Status"
sleep 5
for s in nftables unbound kea-dhcp4-server suricata zeek dazfire-collector dazfire-web; do
  printf '  %-20s %s\n' "$s" "$(systemctl is-active "$s")"
done
echo
$Z/bin/zeekctl status || true
echo
echo "Done. Dashboard: http://10.10.10.1:8080  (from client-01's browser,"
echo "or from Windows via SSH tunnel; see README section 5)."
echo "Backups of replaced files: $BK"
