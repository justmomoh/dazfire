#!/usr/bin/env python3
"""
Patch /etc/nftables.conf for Phases 4 and 5 (idempotent; keeps your own edits).

1. FIX (found in Phase 4 testing): Phase 1 put `log ... limit rate ... drop`
   in ONE rule. A limit inside a rule is a match: past the rate, the rest of
   the rule (including the drop) is skipped. A real-packet test let 35 of 40
   packets through a "blocked" address. Now the limit applies only to the log
   line, and a separate rule always drops.
2. Dazfire enforcement rules move BEFORE `ct state established,related accept`,
   so an approved block also cuts connections that were already open.
3. Adds the dz_noinet set (block a device's internet, keep local access).

Phase 5 additions (DoH/DoT bypass protection):
4. Sets dz_doh_v4 (DoH resolver IPs), dz_doh_block_if and dz_doh_watch_if
   (which internal interfaces are blocked or only watched).
5. Rules before `ct state established,related accept`: reject TCP/UDP 443/853
   to DoH resolver IPs and port 853 anywhere, for interfaces in the block set;
   log new connections for interfaces in the watch set.
6. `include "/etc/dazfire/doh/doh-v4.nft"` so the address list survives
   nftables reloads and reboots.

Usage: patch_nft.py IN OUT [--lan-policy log|block]
"""
import re
import sys

NOINET_SET = """
    # Devices whose internet access is blocked by an approved Dazfire rule
    set dz_noinet {
        type ether_addr
        comment "Dazfire: no internet (approved rules)"
    }
"""

ENFORCE_BLOCK = """\
        # --- Dazfire enforcement (approved rules) ---------------------------
        # Checked BEFORE established traffic, so a block also cuts existing
        # connections. The limit applies only to logging; the drop always runs.
        ip daddr @dz_block_v4 limit rate 10/minute log prefix "dz-block " level info
        ip daddr @dz_block_v4 counter drop
        ether saddr @dz_quarantine limit rate 10/minute log prefix "dz-quar " level info
        ether saddr @dz_quarantine counter drop
        ether saddr @dz_noinet oifname $WAN limit rate 10/minute log prefix "dz-noinet " level info
        ether saddr @dz_noinet oifname $WAN counter drop
        # ---------------------------------------------------------------------
"""

FWD_HOOK = re.compile(r"^(\s*type filter hook forward priority filter; policy drop;\s*\n)", re.M)


def patch_enforcement(text):
    if "set dz_noinet" not in text:
        m = re.search(r"\n    set dz_quarantine \{.*?\n    \}\n", text, re.S)
        if not m:
            raise SystemExit("could not find 'set dz_quarantine' block; is this the Phase 1 ruleset?")
        text = text[:m.end()] + NOINET_SET + text[m.end():]
    # drop every old enforcement line (wherever it is), and the old comments
    lines = [ln for ln in text.splitlines(keepends=True)
             if not re.search(r"@dz_(block_v4|quarantine|noinet)\b", ln)
             and "Dynamic blocks and quarantine come first" not in ln
             and "--- Dazfire enforcement" not in ln
             and "Checked BEFORE established traffic" not in ln
             and "connections. The limit applies only to logging" not in ln
             and not re.match(r"^\s*# -{20,}\s*$", ln)]
    text = "".join(lines)
    if not FWD_HOOK.search(text):
        raise SystemExit("could not find the forward chain hook line")
    text = FWD_HOOK.sub(lambda m: m.group(1) + "\n" + ENFORCE_BLOCK, text, count=1)
    return re.sub(r"\n{3,}", "\n\n", text)



DOH_INCLUDE = 'include "/etc/dazfire/doh/doh-v4.nft"'

DOH_RULES = """\
        # --- Dazfire DoH/DoT bypass protection (Phase 5) -------------------
        # Encrypted DNS to known resolvers (443) and DoT/DoQ (853) skips the
        # filtered resolver. Rejected (fast fallback) for dz_doh_block_if,
        # logged only for dz_doh_watch_if.
        iifname @dz_doh_block_if oifname $WAN ip daddr @dz_doh_v4 meta l4proto { tcp, udp } th dport { 443, 853 } limit rate 10/minute log prefix "dz-doh " level info
        iifname @dz_doh_block_if oifname $WAN ip daddr @dz_doh_v4 meta l4proto tcp th dport { 443, 853 } counter reject with tcp reset
        iifname @dz_doh_block_if oifname $WAN ip daddr @dz_doh_v4 meta l4proto udp th dport { 443, 853 } counter reject
        iifname @dz_doh_block_if oifname $WAN meta l4proto { tcp, udp } th dport 853 limit rate 10/minute log prefix "dz-dot " level info
        iifname @dz_doh_block_if oifname $WAN meta l4proto tcp th dport 853 counter reject with tcp reset
        iifname @dz_doh_block_if oifname $WAN meta l4proto udp th dport 853 counter reject
        iifname @dz_doh_watch_if oifname $WAN ip daddr @dz_doh_v4 meta l4proto { tcp, udp } th dport { 443, 853 } ct state new limit rate 10/minute log prefix "dz-doh-seen " level info
        iifname @dz_doh_watch_if oifname $WAN meta l4proto { tcp, udp } th dport 853 ct state new limit rate 10/minute log prefix "dz-dot-seen " level info
        # --- end DoH/DoT ----------------------------------------------------
"""


def doh_sets(lan_policy, guest=False):
    # Untrusted (and Guest, on the hardware edition) are always blocked
    always = "$IOT, $GUEST" if guest else "$IOT"
    block = always + ", $LAN" if lan_policy == "block" else always
    watch = "" if lan_policy == "block" else "\n        elements = { $LAN }"
    return f"""
    # Known DoH resolver addresses (filled by dazfire-doh-update)
    set dz_doh_v4 {{
        type ipv4_addr
        flags interval
        comment "Dazfire: DoH resolver IPs"
    }}

    # DoH/DoT policy per interface: block (reject) or watch (log only)
    set dz_doh_block_if {{
        type ifname
        elements = {{ {block} }}
    }}
    set dz_doh_watch_if {{
        type ifname{watch}
    }}
"""


def patch(text, lan_policy="log"):
    if lan_policy not in ("log", "block"):
        raise SystemExit("lan policy must be log or block")
    text = patch_enforcement(text)
    text = text.replace("(DoH bypass = Phase 2+)", "(DoH/DoT bypass: Phase 5 rules in chain forward)")
    # remove earlier Phase 5 pieces so the patch is idempotent
    text = re.sub(r"\n    # Known DoH resolver addresses.*?\n    set dz_doh_watch_if \{.*?\n    \}\n", "\n", text, flags=re.S)
    text = re.sub(r"\n        # --- Dazfire DoH/DoT bypass protection.*?# --- end DoH/DoT -+\n", "\n", text, flags=re.S)
    text = "\n".join(ln for ln in text.split("\n") if ln.strip() != DOH_INCLUDE)
    m = re.search(r"\n    set dz_noinet \{.*?\n    \}\n", text, re.S)
    if not m:
        raise SystemExit("could not find 'set dz_noinet' after the Phase 4 patch")
    guest = re.search(r'^define GUEST\s*=', text, re.M) is not None
    text = text[:m.end()] + doh_sets(lan_policy, guest) + text[m.end():]
    fwd = FWD_HOOK.search(text)
    est = re.compile(r"^\s*ct state established,related accept\s*$", re.M).search(text, fwd.end())
    if not est:
        raise SystemExit("could not find 'ct state established,related accept' in the forward chain")
    text = text[:est.start()] + "\n" + DOH_RULES + text[est.start():]
    text = re.sub(r"\n{3,}", "\n\n", text).rstrip("\n") + "\n\n" + \
        DOH_INCLUDE + "\n"
    return text


if __name__ == "__main__":
    args = sys.argv[1:]
    pol = "log"
    if "--lan-policy" in args:
        i = args.index("--lan-policy")
        pol = args[i + 1]
        del args[i:i + 2]
    src, dst = args[0], args[1]
    with open(src) as f:
        new = patch(f.read(), pol)
    with open(dst, "w") as f:
        f.write(new)
    print("patched:", dst, "(lan DoH policy:", pol + ")")
