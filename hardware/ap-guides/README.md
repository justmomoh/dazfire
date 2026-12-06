# Access point guides

Dazfire's **AP port** accepts any access point. What the AP sends decides how much separation you get:

| The AP sends | Dazfire puts it on | What you get |
|---|---|---|
| Untagged traffic (any normal router in AP mode) | **Trusted** | One network. Sort devices with **Move to Untrusted…** (groups by MAC) |
| VLAN 30 | **Untrusted** (10.10.30.x) | Real separation: these devices can't start connections to Trusted |
| VLAN 40 | **Guest** (10.10.40.x) | Internet only |

You can swap APs at any time by moving one cable. Nothing changes on Dazfire. To see what an AP is actually sending, run:

```bash
sudo dazfire-check-ap
```

While it listens, open a web page on a phone connected to each Wi-Fi network.

---

## Any Wi-Fi router, as a plain access point (no VLANs)

1. **Set the router to Access Point mode.** In its settings this may be called "AP mode", "Access Point" or "Bridge mode". Set it before you plug it into Dazfire.
2. **Plug one of the router's LAN ports into Dazfire's AP port.** Some routers use their Internet/WAN port in AP mode; follow its manual.
3. **Turn off the router's own DHCP** if AP mode doesn't do it automatically, so Dazfire hands out the addresses.
4. Optional: give the router a fixed address of **10.10.10.2** so you can reach its settings. **http://ap.dazfire.home** points there.

The router's own "guest network" usually stops working in AP mode, or it isn't really separated. Use a VLAN AP if you need a proper Guest network.

## Linksys WRT3200ACM with OpenWrt

Already set up: see `../openwrt/README.md`. Since 0.10.2 Home leaves the Linksys untagged; Things is VLAN 30 and Guest VLAN 40. A Linksys set up with an older script tags Home with VLAN 10: re-run `dazfire-ap-setup.sh`, or set `VLAN_TRUSTED=10` in `ports.conf`.

## ASUS ExpertWiFi (EBR63 and similar)

The ExpertWiFi line supports VLANs and up to five networks ("SDN" profiles). Menu names below are from ASUS's documentation; your firmware may word them slightly differently.

1. **Update the firmware** first: *Administration → Firmware Upgrade*.
2. **Operation mode: Access Point (AP) mode.** In AP mode Dazfire does DHCP, DNS and the firewall.
3. **Main network "Home":** your trusted SSID. Leave it **untagged**; it lands on Trusted.
4. **Add a network "Things"** (*Self-Defined Network* / *Guest Network Pro*, or a VLAN profile) and give it **VLAN ID 30**. It's for cameras, plugs and TVs.
5. **Add a network "Guest" with VLAN ID 40.** Turn on its client isolation ("AP isolated") so guests can't see each other.
6. **The port cabled to Dazfire:** leave it at its default, which carries all tagged and untagged traffic. ASUS calls this mode "All" or "Trunk".
7. **Optional, wired devices on the ASUS's LAN ports:** set a port to **Access mode** with the *Things* profile (VLAN 30) to make whatever is plugged into it Untrusted, for example a PS5.
8. **Check it from Dazfire:** run `sudo dazfire-check-ap`. With a phone on each network, it should report *Untrusted LIVE* and *Guest LIVE*.

**Smart-home devices (tips that usually matter):**
- **Things on 2.4 GHz only:** cheap plugs and sensors can't use 5 GHz, and band steering ("Smart Connect") confuses them.
- **Things on WPA2-Personal**, not WPA2/WPA3 mixed. If some devices still won't join, turn off Wi-Fi 6 (802.11ax) for that network or band.
- **WPS pairing** (some door sensors need it) normally works only on the **main** network, so a WPS-paired device joins Trusted. Afterwards, use **Move to Untrusted…** in the dashboard, or re-pair it to Things through its app if the app allows.
- **Use the same network names and passwords as your old access point.** Devices then move across on their own.

**If VLAN 30 or 40 never shows up** in AP mode, this ASUS model or firmware doesn't send tagged SSIDs while in AP mode. You still have a working Trusted network with groups, and any other VLAN-capable AP will do the rest.

## TP-Link Omada EAP (standalone, no controller)

1. **Give each SSID a VLAN** in the AP's settings: Home → none (untagged), Things → 30, Guest → 40.
2. **Plug the AP into Dazfire's AP port.** If the AP needs PoE, power it with a PoE injector.
3. **Run `sudo dazfire-check-ap`** to confirm the VLANs are arriving.
