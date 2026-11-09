# Real-packet test: DoH/DoT bypass protection

Run as root on a Linux box or VM you can experiment on, never on the live firewall:

```bash
python3 ../../patch_nft.py /path/to/phase1/nftables.conf /tmp/dazfire-phase5.nft
sudo python3 e2e_doh.py /tmp/dazfire-phase5.nft
```

Builds LAN-client, IoT-client, router and "internet" namespaces. 9.9.9.9 plays a
known DoH resolver and 93.184.215.14 an ordinary server, each with TCP and UDP
listeners on 443 and 853. The real updater fills `dz_doh_v4` through real nft.
21 checks; expected result `21/21 checks passed`.
