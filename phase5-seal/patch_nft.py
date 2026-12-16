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

Version 0.6 additions (device groups):
7. Set dz_untrusted (MACs moved to the Untrusted group by approved rules).
   Untrusted-group devices can't reach SSH or the dashboard, and their
   encrypted DNS is always rejected, wherever they are plugged in.
8. Works without an Untrusted interface (simple mode: one flat network).
9. (0.7) The Isolated port, when defined, is always DoH-blocked too.
10. (0.10) Access to Dazfire itself: sets dz_admin / dz_admin_on (dashboard
    and SSH allowlist by MAC) and dz_remote_if (Tailscale), filled from the
    root-only include /etc/dazfire/fw/access.nft. The Management port is never
    affected.

11. (0.13) AI egress pinning: the AI service's user may reach only the AI you chose:
    a local machine's address and port (set dz_ai_local), or public addresses on the
    provider's HTTPS port (set dz_ai_cloud). Both sets are filled by the enforcer.
    Skipped when the dazfire-ai user doesn't exist (nft refuses unknown user names).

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

UNTRUSTED_SET = """
    # Dazfire: Untrusted group (MACs from approved rules; filled by the enforcer)
    set dz_untrusted {
        type ether_addr
        comment "Dazfire: Untrusted group"
    }
"""

UNTRUSTED_INPUT = """\
        # Dazfire: Untrusted group: no SSH, no dashboard, wherever the device is plugged in
        ether saddr @dz_untrusted tcp dport { 22, 8080 } counter drop
"""

ACCESS_SETS = """
    # Dazfire: who may reach the dashboard/SSH (dazfire-admin-devices, dazfire-remote-access)
    set dz_admin {
        type ether_addr
        comment "Dazfire: devices allowed to reach the dashboard and SSH"
    }
    set dz_admin_on {
        type ifname
        comment "Dazfire: allowlist enforced on these interfaces (empty = off)"
    }
    set dz_remote_if {
        type ifname
        comment "Dazfire: remote-access interface (tailscale0 when on)"
    }
"""

ACCESS_INPUT = """\
        # Dazfire: dashboard/SSH allowlist (only when dz_admin_on holds the Trusted interface)
        iifname @dz_admin_on tcp dport { 22, 8080 } ether saddr != @dz_admin counter drop
        # Dazfire: remote access over Tailscale, to the dashboard and SSH only
        iifname @dz_remote_if ip daddr $ROUTER_LAN tcp dport { 22, 8080 } accept
"""

ACCESS_INCLUDE = 'include "/etc/dazfire/fw/access.nft"'

INPUT_LO = re.compile(r'^(\s*iif "lo" accept\s*\n)', re.M)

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

AI_SETS = """
    # Dazfire (0.13): where the AI service may connect (filled by the enforcer)
    set dz_ai_local {
        type ipv4_addr . inet_service
        comment "Dazfire: the local AI machine (address . port)"
    }
    set dz_ai_cloud {
        type inet_service
        comment "Dazfire: ports a cloud AI may use on public addresses (empty for a local AI)"
    }
"""

AI_OUTPUT = """\
        # --- Dazfire AI egress (0.13): the AI service reaches only the AI you chose ---
        meta skuid "dazfire-ai" oifname "lo" accept
        meta skuid "dazfire-ai" ip daddr . tcp dport @dz_ai_local accept
        meta skuid "dazfire-ai" ip daddr != { 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/4 } tcp dport @dz_ai_cloud accept
        meta skuid "dazfire-ai" limit rate 10/minute log prefix "dz-ai-egress " level info
        meta skuid "dazfire-ai" counter reject with icmpx type admin-prohibited
        # --- end AI egress ---
"""

OUT_HOOK = re.compile(r"^(\s*type filter hook output priority filter; policy accept;\s*\n)", re.M)


def patch_ai_egress(text, have_user=None):
    """Idempotent: drop any earlier AI egress pieces, then add them again."""
    text = re.sub(r"\n    # Dazfire \(0\.13\): where the AI service may connect.*?\n    set dz_ai_cloud \{.*?\n    \}\n",
                  "\n", text, flags=re.S)
    text = re.sub(r"\n?        # --- Dazfire AI egress.*?# --- end AI egress ---\n", "\n", text, flags=re.S)
    if have_user is None:
        try:
            import pwd
            pwd.getpwnam("dazfire-ai")
            have_user = True
        except (KeyError, ImportError):
            have_user = False
    if not have_user:
        return text
    m = re.search(r"\n    set dz_remote_if \{.*?\n    \}\n", text, re.S)
    if not m or not OUT_HOOK.search(text):
        raise SystemExit("could not find where to add the AI egress rules")
    text = text[:m.end()] + AI_SETS + text[m.end():]
    return OUT_HOOK.sub(lambda mm: mm.group(1) + AI_OUTPUT, text, count=1)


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
    # Untrusted group (0.6): set after dz_noinet, SSH/dashboard block in chain input
    text = "".join(ln for ln in text.splitlines(keepends=True)
                   if "@dz_untrusted" not in ln or "dz_doh" in ln)
    text = text.replace("        # Dazfire: Untrusted group: no SSH, no dashboard, wherever the device is plugged in\n", "")
    if "set dz_untrusted" not in text:
        m = re.search(r"\n    set dz_noinet \{.*?\n    \}\n", text, re.S)
        text = text[:m.end()] + UNTRUSTED_SET + text[m.end():]
    if not INPUT_LO.search(text):
        raise SystemExit("could not find 'iif \"lo\" accept' in the input chain")
    # Access to Dazfire itself (0.10): sets after dz_untrusted, rules right after the Untrusted-group rule
    text = re.sub(r"\n    # Dazfire: who may reach the dashboard/SSH.*?\n    set dz_remote_if \{.*?\n    \}\n", "\n", text,
                  flags=re.S)
    text = "".join(ln for ln in text.splitlines(keepends=True)
                   if "@dz_admin" not in ln and "@dz_remote_if" not in ln
                   and "# Dazfire: dashboard/SSH allowlist" not in ln and "# Dazfire: remote access over" not in ln)
    m = re.search(r"\n    set dz_untrusted \{.*?\n    \}\n", text, re.S)
    text = text[:m.end()] + ACCESS_SETS + text[m.end():]
    text = INPUT_LO.sub(lambda m: m.group(1) + UNTRUSTED_INPUT + ACCESS_INPUT, text, count=1)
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
        # Untrusted group (by MAC): always rejected, like the Untrusted interface
        ether saddr @dz_untrusted oifname $WAN ip daddr @dz_doh_v4 meta l4proto { tcp, udp } th dport { 443, 853 } limit rate 10/minute log prefix "dz-doh " level info
        ether saddr @dz_untrusted oifname $WAN ip daddr @dz_doh_v4 meta l4proto tcp th dport { 443, 853 } counter reject with tcp reset
        ether saddr @dz_untrusted oifname $WAN ip daddr @dz_doh_v4 meta l4proto udp th dport { 443, 853 } counter reject
        ether saddr @dz_untrusted oifname $WAN meta l4proto { tcp, udp } th dport 853 limit rate 10/minute log prefix "dz-dot " level info
        ether saddr @dz_untrusted oifname $WAN meta l4proto tcp th dport 853 counter reject with tcp reset
        ether saddr @dz_untrusted oifname $WAN meta l4proto udp th dport 853 counter reject
        iifname @dz_doh_watch_if oifname $WAN ip daddr @dz_doh_v4 meta l4proto { tcp, udp } th dport { 443, 853 } ct state new limit rate 10/minute log prefix "dz-doh-seen " level info
        iifname @dz_doh_watch_if oifname $WAN meta l4proto { tcp, udp } th dport 853 ct state new limit rate 10/minute log prefix "dz-dot-seen " level info
        # --- end DoH/DoT ----------------------------------------------------
"""


def doh_sets(lan_policy, guest=False, iot=True, iso=False):
    # Untrusted (and Guest, on the hardware edition) are always blocked.
    # Simple mode has neither: only the LAN, plus the Untrusted group by MAC.
    always = (["$IOT"] if iot else []) + (["$GUEST"] if guest else []) + (["$ISO"] if iso else [])
    block_l = always + ["$LAN"] if lan_policy == "block" else always
    block = f"\n        elements = {{ {', '.join(block_l)} }}" if block_l else ""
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
        type ifname{block}
    }}
    set dz_doh_watch_if {{
        type ifname{watch}
    }}
"""


def patch(text, lan_policy="log", have_user=None):
    if lan_policy not in ("log", "block"):
        raise SystemExit("lan policy must be log or block")
    text = patch_enforcement(text)
    text = patch_ai_egress(text, have_user)
    text = text.replace("(DoH bypass = Phase 2+)", "(DoH/DoT bypass: Phase 5 rules in chain forward)")
    # remove earlier Phase 5 pieces so the patch is idempotent
    text = re.sub(r"\n    # Known DoH resolver addresses.*?\n    set dz_doh_watch_if \{.*?\n    \}\n", "\n", text, flags=re.S)
    text = re.sub(r"\n        # --- Dazfire DoH/DoT bypass protection.*?# --- end DoH/DoT -+\n", "\n", text, flags=re.S)
    text = "\n".join(ln for ln in text.split("\n") if ln.strip() not in (DOH_INCLUDE, ACCESS_INCLUDE))
    m = re.search(r"\n    set dz_noinet \{.*?\n    \}\n", text, re.S)
    if not m:
        raise SystemExit("could not find 'set dz_noinet' after the Phase 4 patch")
    guest = re.search(r'^define GUEST\s*=', text, re.M) is not None
    iot = re.search(r'^define IOT\s*=', text, re.M) is not None
    iso = re.search(r'^define ISO\s*=', text, re.M) is not None
    text = text[:m.end()] + doh_sets(lan_policy, guest, iot, iso) + text[m.end():]
    fwd = FWD_HOOK.search(text)
    est = re.compile(r"^\s*ct state established,related accept\s*$", re.M).search(text, fwd.end())
    if not est:
        raise SystemExit("could not find 'ct state established,related accept' in the forward chain")
    text = text[:est.start()] + "\n" + DOH_RULES + text[est.start():]
    text = re.sub(r"\n{3,}", "\n\n", text).rstrip("\n") + "\n\n" + \
        DOH_INCLUDE + "\n" + ACCESS_INCLUDE + "\n"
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
