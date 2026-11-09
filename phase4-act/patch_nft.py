#!/usr/bin/env python3
"""
Patch /etc/nftables.conf for Phase 4 (idempotent; keeps your own edits).

1. FIX (found in Phase 4 testing): Phase 1 put `log ... limit rate ... drop`
   in ONE rule. A limit inside a rule is a match: past the rate, the rest of
   the rule (including the drop) is skipped. A real-packet test let 35 of 40
   packets through a "blocked" address. Now the limit applies only to the log
   line, and a separate rule always drops.
2. Dazfire enforcement rules move BEFORE `ct state established,related accept`,
   so an approved block also cuts connections that were already open.
3. Adds the dz_noinet set (block a device's internet, keep local access).

Usage: patch_nft.py IN OUT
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


def patch(text):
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


if __name__ == "__main__":
    src, dst = sys.argv[1], sys.argv[2]
    with open(src) as f:
        new = patch(f.read())
    with open(dst, "w") as f:
        f.write(new)
    print("patched:", dst)
