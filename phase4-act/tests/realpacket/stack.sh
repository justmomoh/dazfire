#!/usr/bin/env bash
set -e
RULESET="${1:-/tmp/dazfire-phase4.nft}"   # usage: sudo ./stack.sh /tmp/dazfire-phase4.nft
for n in dzR; do ip netns del $n 2>/dev/null || true; done
ip netns add dzR; ip netns exec dzR ip link set lo up
ip link add ens34 type veth peer name ens33; ip link set ens34 netns dzR; ip link set ens33 netns dzR
ip netns exec dzR nft -f "${RULESET}"
T=$(mktemp -d); chmod 755 $T
printf '# Managed by dazfire-enforcer (approved rules). Do not edit.\nserver:\n' > $T/rules.conf
cat > $T/c.conf <<C
[paths]
db = $T/main.db
[web]
bind = 127.0.0.1
port = 18111
[ai]
provider = offline
state_db = $T/ai.db
socket = $T/ai.sock
[enforcer]
socket = $T/enf.sock
state_db = $T/rules.db
pin_file = $T/pin
unbound_rules_file = $T/rules.conf
C
cd "$(dirname "$(readlink -f "$0")")/../../opt/dazfire"
python3 -B -c "from dazfire.ai.redteam import _seed; _seed('$T/main.db','iot-cam')"
printf '%s' '246810' | python3 -B -c 'import sys; from dazfire.enforce.pin import make_hash; print(make_hash(sys.stdin.read()))' > $T/pin
export DAZFIRE_CONF=$T/c.conf
ip netns exec dzR env DAZFIRE_CONF=$T/c.conf python3 -B -m dazfire.enforce.service > $T/enf.log 2>&1 & E=$!
python3 -B -m dazfire.ai.service > $T/ai.log 2>&1 & A=$!
sleep 1.5
python3 -B -m dazfire.web > $T/web.log 2>&1 & W=$!
sleep 1.5
U=http://127.0.0.1:18111; H='-H Content-Type:application/json -H X-Dazfire-Request:1'
j() { python3 -c "import json,sys; d=json.load(sys.stdin); print($1)"; }
echo "1) rules overview:"; curl -s $U/api/rules | j "'pin_set=',d['pin_set'],'pending=',len(d['pending']),'active=',len(d['active'])"
echo "2) device button -> proposal:"; curl -s $H -d '{"type":"block_device_internet","mac":"02:00:00:00:00:30"}' $U/api/rules/manual | j "d['id'], d['description'][:90]"
echo "3) approve with wrong PIN:"; curl -s $H -d '{"id":1,"pin":"111111"}' $U/api/rules/approve | j "d"
echo "4) approve with right PIN:"; curl -s $H -d '{"id":1,"pin":"246810"}' $U/api/rules/approve | j "d['status']"
echo "5) nft set in router ns:"; ip netns exec dzR nft list set inet filter dz_noinet | grep -o 'elements = {[^}]*}'
echo "6) text request (offline AI):"; curl -s $H -d '{"text":"block tiktok after 9pm"}' $U/api/rules/request | j "d['ai']['result']['clarification_needed'][:70], d['proposals']"
echo "7) CSRF on approve (no header):"; curl -s -o /dev/null -w '%{http_code}\n' -H Content-Type:application/json -d '{"id":1,"pin":"246810"}' $U/api/rules/approve
echo "8) remove with PIN:"; curl -s $H -d '{"id":1,"pin":"246810"}' $U/api/rules/remove | j "d"
echo "9) set after removal:"; ip netns exec dzR nft list set inet filter dz_noinet | grep -c '02:00:00:00:00:30' || true
echo "10) enforcer socket mode:"; ls -l $T/enf.sock | cut -c1-10
kill $E $A $W; ip netns del dzR
grep -iE "error|traceback" $T/enf.log $T/web.log $T/ai.log | head -5 || true
