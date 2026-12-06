# Linksys WRT3200ACM → Dazfire access point (OpenWrt)

The WRT3200ACM stops being your router. It becomes an access point plus a small VLAN switch, and Dazfire does routing, DHCP, DNS and the firewall.

| On the Linksys | Goes to | Dazfire zone |
|---|---|---|
| Wi-Fi **Home** (5 GHz) | untagged | Trusted |
| Wi-Fi **Things** (2.4 GHz) | VLAN 30 | Untrusted |
| Wi-Fi **Guest** (2.4 GHz, guests can't see each other) | VLAN 40 | Guest (internet only) |
| LAN 1, LAN 2 | untagged | Trusted |
| LAN 3, LAN 4 (PS5 etc.) | VLAN 30 | Untrusted |
| **Internet** port | uplink to Dazfire `enp2s0f2`, Home untagged, VLANs 30/40 tagged | (trunk) |
| The AP itself | 10.10.10.2 | managed from Trusted only |

**Known limitation:** this router's Wi-Fi driver (`mwlwifi`) is no longer developed. WPA3 isn't available, so the networks use WPA2 with strong passwords. Some owners report occasional Wi-Fi drop-outs. If that happens, any VLAN-capable access point can replace it later with the same VLAN numbers, and Dazfire needs no changes.

---

## Before you start (5 min)

1. **Write down your current Wi-Fi name and password.** You'll reuse them for the **Things** network, so your cameras and door sensors reconnect on their own, straight into Untrusted. No re-pairing needed.
2. Take screenshots of anything else you set up on the Linksys: port forwards and reserved addresses.
3. **Download OpenWrt** on your PC:
   - Go to **firmware-selector.openwrt.org**, type `WRT3200ACM`, and choose the **latest stable release** (not a SNAPSHOT).
   - Download the **FACTORY** image (a file ending in `-squashfs-factory.img`).
   - Download `dazfire-ap-setup.sh` from this kit to the same folder.

The WRT3200ACM has **two firmware partitions**. Flashing OpenWrt writes to the spare one and keeps your current Linksys firmware on the other, which is your way back (see *Rollback*).

## 1. Flash OpenWrt (10 min)

1. Unplug the cable from the Linksys **Internet** port. Connect your PC by cable to **LAN 1**.
2. Open **http://192.168.1.1** and log in to the Linksys page.
3. Go to **Connectivity → Basic → Router Firmware Update → Manual → Choose File**, pick the FACTORY `.img` and click **Start**. Accept the warnings.
4. Wait about 5 minutes, until the power light is steady. **Don't switch the router off during this.**
5. Open **http://192.168.1.1** again. You should now see the OpenWrt (LuCI) login. Log in as `root` with no password, then set a strong password under **System → Administration**.

## 2. Apply the Dazfire layout (5 min)

From PowerShell on the PC, still cabled to LAN 1:
```powershell
cd $HOME\Downloads
scp -O dazfire-ap-setup.sh root@192.168.1.1:/tmp/
ssh root@192.168.1.1 sh /tmp/dazfire-ap-setup.sh
```
(`-O` is needed because OpenWrt only supports the older scp protocol.)

The script:
- asks for the three network names and passwords (reuse your old ones for **Things**) and the country code;
- shows a summary, saves a backup to `/root/config-before-dazfire.tar.gz`, applies the layout and **reboots**.

When the router reboots it moves to 10.10.10.2, so your PC loses the connection. That's expected.

## 3. Connect it to Dazfire

Cable the Linksys **Internet** port to Dazfire's **trunk port** (`enp2s0f2`). From any Trusted device, the AP is then at **http://10.10.10.2** (or `ssh root@10.10.10.2`).

Continue with **Stage 3** of the main runbook (`../README.md`).

## Rollback

- **Back to the original Linksys firmware:** OpenWrt's *Advanced Reboot* page (package `luci-app-advanced-reboot`) can boot the other partition. If the router can't be reached at all, see the OpenWrt wiki page *Linksys WRT AC Series* for the power-cycle method that switches partitions. The original firmware comes back with its old settings.
- **Undo just the Dazfire layout** (stay on OpenWrt): `sysupgrade -r /root/config-before-dazfire.tar.gz`, then reboot.
- **Router unreachable on OpenWrt:** hold the reset button for about 10 seconds to restore OpenWrt defaults (back to 192.168.1.1).
