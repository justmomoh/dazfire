# Dazfire, hardware edition: Lenovo P340 Tiny

Dazfire runs in one of two modes on the same box:

| | **Simple mode** (`simple/`) | **Advanced mode** (this page) |
|---|---|---|
| For | Anyone: one command, any Wi-Fi router | Full separation of smart devices |
| Wi-Fi | Your own router in Access Point mode | A VLAN access point (WRT3200ACM with OpenWrt) |
| Networks | One network; devices sorted into Trusted / Untrusted **groups** by MAC | Separate Trusted, Untrusted, Guest and Management networks |
| Untrusted devices can reach your computers | Yes, directly over Wi-Fi (Dazfire never sees it) | No, blocked by the firewall |
| Install | `cd simple && sudo ./install.sh` | Stages 1-3 below |

Both modes have the same dashboard, AI and approval PIN, and both have the **Move to Untrusted…** button (new in 0.6). In advanced mode the button moves a device without recabling it: it loses access to the dashboard, SSH and encrypted DNS. New here and unsure? Start with simple mode: see `simple/README.md`.

**Already running advanced mode? Upgrade to 0.6** (about 2 minutes; approved rules, settings and your PIN are kept):
```bash
cd ~/dazfire-hw/phase5 && sudo ./install.sh
```

## Advanced mode: P340 Tiny + Linksys WRT3200ACM

This setup moves Dazfire from the VMware lab onto real hardware, with three zones, a guest network and a management port.

```
 Modem ─── eno2 (WAN)
           │      Dazfire (P340 Tiny)
           ├ enp2s0f0  Trusted, wired                10.10.10.0/24
           ├ enp2s0f1  Untrusted, wired              10.10.30.0/24
           ├ enp2s0f2  ══ trunk ══ WRT3200ACM "Internet" port
           │                       ├ Wi-Fi Home   5 GHz   VLAN 10 → Trusted
           │                       ├ Wi-Fi Things 2.4 GHz VLAN 30 → Untrusted
           │                       ├ Wi-Fi Guest  2.4 GHz VLAN 40 → Guest 10.10.40.0/24
           │                       ├ LAN 1-2 → Trusted   LAN 3-4 → Untrusted (PS5)
           └ enp2s0f3  Management: SSH only          10.10.99.1
```

| Zone | Can reach | Can't reach |
|---|---|---|
| **Trusted** (wired + Home) | internet, Untrusted (casting, controlling devices), the dashboard, SSH | Guest |
| **Untrusted** (wired + Things + LAN 3-4) | internet | Trusted, Guest, the firewall's SSH and dashboard |
| **Guest** | internet | everything internal, including each other |
| **Management** | SSH to Dazfire | internet, every zone |

Encrypted-DNS bypass (DoH/DoT/DoQ) is blocked for Untrusted and Guest, and logged for Trusted. Approved quarantine and "no internet" rules work on Wi-Fi devices exactly as on wired ones.

**What's in the kit** (the `dazfire-hw.zip` download bundles phases 2 to 5 next to these folders):

| Folder | What it is |
|---|---|
| `phase1-hw/` | Phase 1 for this hardware: port names in `ports.conf`, bridges, VLANs, Guest, Management, Wi-Fi off on the Tiny |
| `../phase3-explain/` `../phase4-act/` | Unchanged. They read the port names from the firewall rules |
| `simple/` | **Simple mode:** one installer for everything (auto-detects ports, then runs Phases 2-5) |
| `../phase2-see/` | Works with one network (simple mode) or two (advanced) |
| `../phase5-seal/` | v0.6.0: the Untrusted group (**Move to Untrusted…**), a self-lockout guard, simple-mode support, Guest always DoH-blocked |
| `openwrt/` | WRT3200ACM flash guide + `dazfire-ap-setup.sh` |
| `tests/e2e_hw.py` | Real-packet test of the advanced layout (48 checks) |
| `tests/e2e_simple.py` | Real-packet test of simple mode (36 checks) |

---

## Stage 1: install, with your home network untouched (about 1 hour)

Your Linksys keeps running the house. Dazfire sits behind it and is tested with one PC.

```
 Modem ── Linksys (still your router) ── LAN port ── Dazfire eno2
                                         Dazfire enp2s0f0 ── your PC (test)
```

1. **Cable it:** Dazfire **`eno2`** (onboard port) to any **Linksys LAN port**. Leave the Tiny's Wi-Fi on for now.
2. **Copy the kit** from Windows to the Tiny over Wi-Fi (`ip -br addr show wlo1` on the Tiny shows its address):
   ```powershell
   scp $HOME\Downloads\dazfire-hw.zip dazzle@<Tiny Wi-Fi address>:~
   ```
3. **Phase 1, at the console** (keyboard and monitor; the installer turns Wi-Fi off). Type:
   ```bash
   cd ~ && unzip -o dazfire-hw.zip && cd dazfire-hw/phase1-hw && sudo ./install.sh
   ```
   It shows the port map, asks once, and installs. At the end you should see:
   - `unbound`, `kea-dhcp4-server` and `dazfire-dhcp-watch` **active**, `nftables` **active** and `firewall rules loaded`;
   - a WAN address like `192.168.1.x`;
   - `internet 200`.
4. **Plug your PC into `enp2s0f0` (Trusted).** It gets a 10.10.10.x address and internet through Dazfire. From now on, use SSH from Windows with normal copy and paste:
   ```powershell
   ssh dazzle@10.10.10.1
   ```
5. **Phases 2 to 5, over SSH**, in order, exactly as in the lab:
   ```bash
   cd ~/dazfire-hw/phase2 && sudo ./install.sh
   cd ~/dazfire-hw/phase3 && sudo ./install.sh     # then: sudo dazfire-set-key
   cd ~/dazfire-hw/phase4 && sudo ./install.sh     # sets your approval PIN
   cd ~/dazfire-hw/phase5 && sudo ./install.sh
   ```

## Stage 2: test before anyone depends on it (20 min)

| Test | How | Expect |
|---|---|---|
| Trusted works | PC on `enp2s0f0`: open a website, then **http://10.10.10.1:8080** | Both load |
| Untrusted isolation | Move the PC to `enp2s0f1`: open a website, then `ssh dazzle@10.10.30.1` | Website loads, SSH times out |
| Encrypted DNS blocked | PC on `enp2s0f1`: `curl.exe -m 5 https://1.1.1.1` | Fails right away (rejected) |
| Management door | PC on `enp2s0f3`: `ssh dazzle@10.10.99.1`, then open a website | SSH works, website doesn't |
| Dashboard over Management | `ssh -L 8080:10.10.10.1:8080 dazzle@10.10.99.1`, then browse **http://localhost:8080** | Dashboard loads |
| AI still safe | `sudo dazfire-redteam` | 9/9 |

## Stage 3: the cut-over (about 1 hour, household offline for part of it)

1. **Flash and configure the Linksys:** follow `openwrt/README.md`, steps 1 and 2. Reuse your current Wi-Fi name and password for **Things**.
2. **Recable:**
   - Modem → Dazfire **`eno2`** (this cable used to go to the Linksys Internet port).
   - Linksys **Internet** port → Dazfire **`enp2s0f2`** (trunk).
   - Power-cycle the modem. Many ISP modems only hand an address to a newly connected device after a restart.
3. **Check on Dazfire** (SSH from your PC on `enp2s0f0`):
   ```bash
   ip -br addr show eno2                       # your ISP address (or the ISP router's, see note)
   ip -d link show enp2s0f2.10 | grep vlan     # "vlan protocol 802.1Q id 10": tagging is live
   sudo dazfire-doh-policy                     # blocked: br-untrusted, enp2s0f2.40
   ```
4. **Join devices:**
   - **Phones and laptops:** connect to **Home**, and **forget the old network name**. Otherwise they'll join Things, now Untrusted, because it uses that name.
   - **Cameras and door sensors:** these reconnect to **Things** on their own. Check that they appear in the dashboard as **Untrusted** with 10.10.30.x addresses.
   - **Guest:** a visitor's phone on **Guest** gets 10.10.40.x and internet only.
5. **Watch it for a day or two.** Your door sensors and cameras should stay online, and the dashboard should show traffic in both zones.

**If your ISP box is a modem *and* router in one:** Dazfire works behind it as is ("double NAT"), which is fine for browsing, streaming and gaming. For a cleaner setup, ask your ISP to put that box in *bridge mode*.

## Rollback (10 min)

1. Cable the modem back to the Linksys **Internet** port.
2. Boot the Linksys's other firmware partition (see `openwrt/README.md` → *Rollback*). Your original Linksys firmware and settings come back.

Dazfire keeps all its settings. You can try the cut-over again any time.

## Good to know

- **PS5 (LAN 3, Untrusted):** online play works. Dazfire doesn't do UPnP (automatic port opening, a deliberate security choice), so expect NAT Type 2, which is normal. Remote Play from a phone on Home goes through Sony's relay rather than directly.
- **Devices on the same Linksys network or port group talk to each other inside the Linksys**, without passing through Dazfire. For example, a camera and a sensor both on Things. Zone boundaries are always enforced, because anything crossing between zones has to go through Dazfire.
- **Guest isn't inventoried or monitored by the IDS.** That's deliberate, for visitors' privacy. The firewall, DNS filtering and DoH blocking still apply to it.
- **DHCP when you plug something in later:** Kea only serves networks that are up when it starts, so `dazfire-dhcp-watch` restarts it (keeping leases) whenever a zone's port comes up, such as the first laptop on a port or a rescue laptop on the management port. `journalctl -t dazfire-dhcp-watch` shows each restart.
- **The built-in Wi-Fi on the Tiny stays off** (its driver is blocked at boot). A firewall shouldn't keep a side door onto another network.
- **Different hardware?** Edit `phase1-hw/ports.conf` (port names and VLAN numbers). The installer builds every config from it.

## Tested before shipping

`tests/e2e_hw.py` builds this whole home network in Linux network namespaces: real `ifup` on the generated `/etc/network/interfaces`, the real patched ruleset, a simulated access point, Wi-Fi and wired clients, a PS5, a guest, a management laptop and the internet. **48/48 checks pass**, both with and without the kernel's bridge-netfilter module. That covers:
- zone isolation in every direction;
- DNS redirection for every zone;
- DoH/DoT blocking, including Guest, and the live policy switch;
- quarantine and "no internet" on Wi-Fi devices;
- the management port's limits;
- the 0.6 Untrusted group on a Home Wi-Fi device;
- an untagged device on the trunk reaching nothing.

The sandbox kernel had no 802.1Q support, so the actual VLAN tagging is checked on the real box in Stage 3, step 3.

Testing found and fixed two issues:
- Kea refuses to validate a config before its bridges exist, so the installer now validates in a throwaway namespace.
- With bridge-netfilter loaded (Docker and others load it), traffic between wired and Wi-Fi devices in the same zone was dropped. Explicit same-zone rules fix that.
