# Real-packet tests

The unit tests check that Dazfire builds the right nftables commands. These tests
check that the rules actually stop packets. That is how the Phase 1 rule-order
flaw (35 of 40 packets passing a "block") was found.

Both scripts create throwaway network namespaces (client, router, internet),
load a Dazfire ruleset into the router namespace and send real traffic through it.
Run them as root on a Linux box or VM you can experiment on, never on the live
firewall.

```bash
# 1. Build the Phase 4 ruleset from the Phase 1 config
python3 ../../patch_nft.py ../../../phase1-protect/etc/nftables.conf /tmp/dazfire-phase4.nft

# 2. Enforcer against real nftables: block, quarantine, domain/IP blocks,
#    expiry, reconcile after a flush, cut of established connections (22 checks)
sudo python3 e2e_netns.py /tmp/dazfire-phase4.nft

# 3. Whole stack: enforcer, AI and web services wired together over their sockets
sudo ./stack.sh /tmp/dazfire-phase4.nft
```

The scripts create veth interfaces named after the lab interfaces in the
Phase 1 ruleset (ens33, ens34, ...). The test "internet" server is 93.184.215.14,
because the enforcer correctly refuses to block TEST-NET documentation ranges.
