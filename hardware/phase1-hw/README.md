# Phase 1, hardware edition

Network foundation for the P340 Tiny: three zones, a VLAN trunk to the access point, a guest network, a management port and the built-in Wi-Fi turned off.

- **Port names and VLAN numbers:** `ports.conf`. The installer generates `/etc/network/interfaces`, `/etc/nftables.conf` and `/etc/kea/kea-dhcp4.conf` from the files in `templates/`.
- **Install:** `sudo ./install.sh`, at the console.
- **Full runbook:** `README.md` (Stage 1).
