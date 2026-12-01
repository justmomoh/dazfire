# Phase 1: the network

- **`ports.conf`:** which port does what (internet, access point, wired Trusted, Isolated, management) and the VLAN numbers.
- **`render.py`:** builds `/etc/network/interfaces`, `/etc/nftables.conf`, `/etc/kea/kea-dhcp4.conf` and Unbound's config from `ports.conf`. Run `python3 render.py plan` to see the port plan without changing anything.
- **`install.sh`:** checks every file (`nft -c`, `ifquery`, Kea in a throwaway namespace) before anything changes, backs up what it replaces, then switches over. Usually run by `../install.sh`.
- **`dazfire-check-ap`:** shows which VLANs your access point is actually sending.

The full runbook is in `../README.md`.
