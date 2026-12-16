# Dazfire 0.10.2, hardware edition: one box, any access point

```
 Modem ─── eno2        Internet
           enp2s0f2    Wi-Fi access point ── Linksys / ASUS / any router in AP mode
                         untagged          → Trusted     10.10.10.0/24
                         VLAN 30           → Untrusted   10.10.30.0/24
                         VLAN 40           → Guest       10.10.40.0/24
           enp2s0f0    Trusted, wired     (desktop, spare)
           enp2s0f1    Isolated           internet only   10.10.50.0/24  (add a switch for more)
           enp2s0f3    Management         SSH to Dazfire only  10.10.99.1
```

There is no mode to choose. **Dazfire separates as much as your access point allows:**

| Your access point | What you get |
|---|---|
| Any Wi-Fi router in AP mode (sends everything untagged) | Everything joins Trusted. Sort devices with **Move to Untrusted…** (groups by MAC: no dashboard, no SSH, no encrypted DNS) |
| A VLAN access point (Linksys with OpenWrt, ASUS ExpertWiFi, Omada) | Real separate networks: Untrusted devices can't start connections to Trusted; Guest is internet only |

To swap access points, move one cable. Nothing changes on Dazfire. `sudo dazfire-check-ap` shows what an AP is sending, and the dashboard's **Network separation** tile shows what Dazfire sees.

| Zone | Can reach | Can't reach |
|---|---|---|
| **Trusted** (Home Wi-Fi, plain-AP Wi-Fi, wired port) | internet, Untrusted (casting, controlling devices), dashboard, SSH | Guest, Isolated |
| **Untrusted** (Things Wi-Fi, VLAN 30) | internet | Trusted, Guest, Isolated, dashboard, SSH |
| **Untrusted group** (a Trusted device moved by MAC) | internet, and devices on the same Wi-Fi directly | dashboard, SSH, encrypted DNS |
| **Guest** (VLAN 40) | internet | everything internal |
| **Isolated** (port enp2s0f1) | internet | everything internal; nothing internal can reach it either |
| **Management** (port enp2s0f3) | SSH to Dazfire | internet, every zone |

Encrypted DNS (DoH/DoT/DoQ) is always blocked for Untrusted, Guest, Isolated and the Untrusted group, and logged for Trusted.

**Dashboard and notifications (0.9):**
- The dashboard needs a password: `sudo dazfire-set-dashboard-password`. It's separate from the approval PIN.
- It works on phones and can be added to the home screen.
- Phone notifications through the ntfy app: `sudo dazfire-notify-setup`.

**Access to Dazfire itself (0.10):**
- `sudo dazfire-admin-devices` limits the dashboard and SSH to the devices you list. The Management port always works.
- `sudo dazfire-remote-access setup` reaches the dashboard from anywhere through Tailscale, without opening a port.

## What's in the kit

| Folder | What it is |
|---|---|
| `install.sh` | **The one command.** Fresh box: network + Phases 2-5. Existing Dazfire: upgrades in place |
| `phase1/` | The network: `ports.conf` (which port does what), `render.py` (builds every config), `dazfire-check-ap` |
| `phase2/`-`phase5/` | Visibility, AI, approvals, encrypted-DNS protection and device groups (code v0.7.0) |
| `ap-guides/` | Plain router in AP mode, ASUS ExpertWiFi, TP-Link Omada |
| `openwrt/` | Linksys WRT3200ACM flash guide and `dazfire-ap-setup.sh` |
| `tests/e2e_hw.py` | Real-packet test with four kinds of access point (136 checks) |

## Upgrading your running box (about 15 minutes)

No recabling is needed. `ports.conf` already matches how your box is cabled today. What changes:
- **`enp2s0f1` becomes Isolated.** It used to be "Untrusted, wired". Move anything plugged in there to the Linksys's LAN 3 or 4, which are still Untrusted.
- **Untagged traffic on the AP port is now Trusted.** Before, it reached nothing. The Linksys doesn't send any untagged traffic, so nothing changes for it.

1. **Copy the kit to the box.** Delete old `dazfire-hw*.zip` downloads first, so you don't get `dazfire-hw (1).zip`. Then, from PowerShell:
   ```powershell
   scp $HOME\Downloads\dazfire-hw.zip dazzle@10.10.10.1:~
   ```
2. **Run the upgrade** at the console, or from a laptop on the Management port (`ssh dazzle@10.10.99.1`). The network restarts, so an SSH session over Wi-Fi would drop.
   ```bash
   cd ~ && rm -rf dazfire-hw && unzip -o dazfire-hw.zip && cd dazfire-hw && sudo ./install.sh
   ```
   - It shows the port plan and asks once.
   - It rebuilds the network and points Suricata and Zeek at the Isolated port too.
   - It re-applies Phase 5. Your approved rules, PIN, API key and history are kept.
3. **Check it:**

   | Test | How | Expect |
   |---|---|---|
   | Wi-Fi still fine | Phone on Home and Things, open a website | Both load |
   | AP check | `sudo dazfire-check-ap 30` while using a phone on each network | Untagged, VLAN 30 and 40 show frames |
   | Isolated port | Laptop on `enp2s0f1`: open a website, then try `http://10.10.10.1:8080` | Website loads (10.10.50.x address), dashboard times out |
   | Management door | Laptop on `enp2s0f3`: `ssh dazzle@10.10.99.1` | Works |
   | Dashboard | **https://dazfire.home:8080** | New "Network separation" tile |
   | AI still safe | `sudo dazfire-redteam` | 9/9 |

**If anything goes wrong:** the previous configs are in `/root/dazfire-backup-<time>/`. Copying `etc/network/interfaces`, `etc/nftables.conf` and `etc/kea/kea-dhcp4.conf` back and rebooting restores the 0.6 network.

## A fresh box (about 45 minutes)

1. Install Debian 13. Plug **one** port into your current router. Any port works: the installer uses whichever has internet as the WAN port.
2. Copy the kit to the box, then run `cd dazfire-hw && sudo ./install.sh` at the console.
   - It asks once to confirm the port plan.
   - It asks for your Anthropic API key (press `n` to skip).
   - It asks you to choose an approval PIN.
3. Plug your access point into the AP port, then move the modem cable to the internet port.
4. Open **https://dazfire.home:8080** from a Trusted device.

**Different hardware?** Leave `ports.conf` as it is. Roles whose ports don't exist are filled from the remaining wired ports in this order: AP, Management, Isolated, Trusted. With only two ports, you get the internet port and the AP port. Set a role to `none` to leave it out. The installer always shows the plan before changing anything.

## Good to know

- **Devices on the same Wi-Fi network talk to each other inside the access point**, without passing through Dazfire. This applies to two cameras on Things, two devices on a plain AP, and devices on a switch plugged into the Isolated port. Every boundary between zones is enforced, because crossing one means passing through Dazfire.
- **Guest isn't inventoried or watched by the IDS**, for visitors' privacy. Isolated is: those are your own devices.
- **Trusted is the AP's untagged (main) network.** Leave `VLAN_TRUSTED=none` in `ports.conf` (the default since 0.10.2). Only an access point that insists on tagging its main network needs `VLAN_TRUSTED=10`. Accepting both on one cable made Dazfire copy every untagged broadcast back out tagged, and an ASUS EBR63 then lost track of its own Wi-Fi clients (phones got "could not get IP address").
- **PS5 and UPnP:** Dazfire doesn't do UPnP (a deliberate security choice), so expect NAT Type 2, which is normal.
- **DHCP for late arrivals:** `dazfire-dhcp-watch` restarts Kea when a zone's port comes up, for example the first laptop on the Isolated port.

## Tested before shipping

`tests/e2e_hw.py` renders the configs with the real `phase1/render.py`, brings them up with `ifup`, loads the real patched firewall rules, and sends real packets through **three different access points**:
- a plain router in AP mode;
- the Linksys with untagged Home, VLAN 30/40 and a PS5 on LAN 3;
- an ASUS-style AP with untagged Home, VLAN 30 Things and VLAN 40 Guest;
- an AP that tags its main network, with `VLAN_TRUSTED=10`.

Each run also covers the wired Trusted port, the Isolated port, the Management port and the internet side. **136/136 checks pass**, with and without the kernel's bridge-netfilter module. The sandbox kernel has no 802.1Q support, so the test models each VLAN as its own link; actual tagging is confirmed on the real box with `dazfire-check-ap`.

Testing also found that giving Suricata a third capture interface with `--set` crashes it (Suricata 7). Dazfire now writes the capture list to an include file, which was tested to start capture threads on all three zones.
