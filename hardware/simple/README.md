# Dazfire simple mode

One box between your modem and your Wi-Fi. No VLANs, no flashing and no special access point: **your existing Wi-Fi router keeps doing Wi-Fi**, and Dazfire does everything else.

```
 Modem / ISP router ─── Dazfire (internet port)
                        Dazfire (any other port) ─── your Wi-Fi router, in Access Point mode
                                                      ├ phones, laptops      (Trusted)
                                                      └ cameras, plugs, TVs  (move to Untrusted)
```

## What you need

- A small PC with **at least two wired Ethernet ports** and 8 GB of RAM or more, with Debian 13 installed. For example, a Lenovo ThinkStation P340 Tiny with a 4-port network card.
- A **Wi-Fi router that has an "Access Point" mode**. Almost every home router has one; it may be called "AP mode" or "Bridge mode".
- **An Anthropic API key** (optional). Without one, everything works except the AI explanations.

## Install (about 45 minutes, at the box's keyboard and screen)

1. **Plug one port** of the box into your current router. That port becomes the internet port. Leave the other ports empty for now.
2. **Copy this kit** to the box, then type:
   ```bash
   cd dazfire-hw/simple && sudo ./install.sh
   ```
   - It finds the ports on its own and shows you the layout. Press Enter to accept.
   - It sets up the firewall, then installs everything else.
   - It asks you two things on the way: your **API key** (press `n` to skip) and an **approval PIN** of 6 or more characters. Dazfire asks for this PIN before it blocks anything.
3. **Switch your Wi-Fi router to Access Point mode** in its settings. Then plug it into any of Dazfire's other ports, using one of the router's **LAN** ports. If its manual says AP mode uses the "Internet" port, use that one instead.
4. **Move the modem cable**: modem (or ISP router) → Dazfire's internet port.
5. On your phone or laptop, open **http://dazfire.home:8080**.

## Using it

- **Every device starts as Trusted.** Open a camera, smart plug or TV in the dashboard and click **Move to Untrusted…**. Approve it with your PIN.
- **Untrusted devices still get internet.** They can't open Dazfire's dashboard or SSH, and they can't hide their DNS lookups with encrypted DNS.
- **Block internet…** and **Quarantine…** work the same way: you click, then approve with your PIN.
- Typed requests also work, for example *"block TikTok on the kids' tablet after 9 pm"*. The AI drafts the rule and you approve it.
- **Moving a device back to Trusted** means removing the rule, and that needs your PIN too.
- **Dazfire won't let you lock yourself out.** It refuses to approve "Move to Untrusted" or "Quarantine" from the very device being moved. Approve it from another Trusted device instead.

## What simple mode can and can't do

| Protected | Not protected |
|---|---|
| Everything going to and from the internet: ad, tracker and malware blocking, IDS alerts, AI explanations, approved blocks | Devices on the same Wi-Fi talking **directly to each other**. That traffic stays inside your Wi-Fi router and never reaches Dazfire |
| Encrypted-DNS bypass: blocked for Untrusted devices, logged for Trusted ones | |
| Dazfire's dashboard and SSH are closed to Untrusted devices and to the internet | |

To fully separate smart devices from your computers, use **advanced mode** (`../README.md`). It needs a VLAN-capable access point.

## If something goes wrong

- **No internet for anyone:** put the modem cable back into your Wi-Fi router's Internet port, and switch the router out of AP mode. Your home is back to how it was before Dazfire.
- **Can't open the dashboard:** plug a laptop straight into one of Dazfire's home ports and browse to **http://10.10.10.1:8080**.
- **Locked out completely:** log in at the box's keyboard. Every file the installer replaced is in `/root/dazfire-backup-<date>/`.
- **Your router already uses 10.10.10.x:** the installer stops before changing anything and tells you to change your router's address range first.

## Tested

`../tests/e2e_simple.py` builds this exact setup in Linux network namespaces: a modem, Dazfire, an ordinary Wi-Fi router in AP mode, a wired PC and PS5, and a laptop and camera on Wi-Fi. It sends real packets through the installer's own configs and the real firewall rules. **36/36 checks pass**, with and without the kernel's bridge-netfilter module.
