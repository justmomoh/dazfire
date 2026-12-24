# Dazfire — Phase 5: Seal the DNS bypass

**Goal:** stop devices from skipping Dazfire's filtered DNS by using encrypted DNS.
Phase 1 already forces plain DNS (port 53) to the local resolver. But a device
can still send DNS inside HTTPS (DoH), TLS (DoT) or QUIC (DoQ), and Dazfire never
sees those lookups. Suricata caught a LAN device doing exactly this in Phase 2.

Phase 5 closes the gap in three layers:

| Layer | What it does | Stops |
|---|---|---|
| **DNS** | NXDOMAIN for ~3,500 known DoH hostnames, plus Firefox's canary domain `use-application-dns.net` | Browsers and apps that look up their DoH server by name. Firefox turns default DoH off when it sees the canary |
| **IP** | Rejects TCP/UDP 443 and 853 to ~1,700 known DoH resolver addresses (nftables set `dz_doh_v4`) | Devices with a resolver IP hardcoded, such as `https://1.1.1.1/dns-query`, including DoH over HTTP/3 |
| **Port** | Rejects port 853 to any destination | DNS-over-TLS (Android "Private DNS") and DNS-over-QUIC |

**Policy:**
- **IoT** is always blocked.
- **LAN** is **watched, not blocked**, by default: Dazfire logs it and shows it on the dashboard, but lets it through. To block the LAN as well, run `sudo dazfire-doh-policy lan block`. The change applies live and doesn't reload the firewall, so approved rules stay in force.

Blocks use *reject*, not drop, so a client gives up on encrypted DNS at once and falls back to Dazfire's resolver instead of hanging.

---

## What's protected against bad lists

The address and domain lists come from the internet, so Dazfire treats them as untrusted input that ends up in root-loaded config:

- **Strict parsing.** Only a bare IPv4 address/CIDR, or a valid hostname, per line. Output is re-rendered from parsed values, then validated with `nft -c` and `unbound-checkconf` before going live. If validation fails, the previous file is restored.
- **A bad list can't break the internet.** Dazfire never blocks:
  - shared CDN ranges (Cloudflare, Fastly). One popular DoH IP list includes **234 shared Cloudflare addresses**, which would break ordinary websites.
  - ranges wider than /24, or non-public addresses.
  - the IPs Dazfire depends on (AI API, Debian, GitHub, NTP).
  - any domain that is, or is a parent of, a protected one (`github.com`, `google.com`, `com`…).
- **Poisoned or broken downloads are refused.** If the list suddenly shrinks below 50% of the last good one, the update is refused (`--force` overrides). If no list downloads at all, the old list is kept. The built-in list of major resolvers always applies, even on first boot with no internet.
- **The file nftables loads** (`/etc/dazfire/doh/doh-v4.nft`) is in a root-only directory, never one a service account can write to.

---

## 1. Install (5 min)

1. **Snapshot dazfire-fw** ("before-phase5").
2. Copy, unpack, install:
   ```powershell
   scp $HOME\Downloads\dazfire-phase5.zip dazzle@<dazfire-fw WAN IP>:~
   ```
   ```bash
   cd ~ && unzip -o dazfire-phase5.zip && cd dazfire-phase5 && sudo ./install.sh
   ```
3. The installer does the following:
   - runs the tests
   - patches the ruleset (validated with `nft -c` first)
   - downloads the lists
   - prints the DoH policy
   - checks that the Firefox canary returns **NXDOMAIN**

   Expected near the end:
   ```
   IPs: ~1705 addresses active in dz_doh_v4
   domains: ~3568 blocked (canary use-application-dns.net included)
   DoH/DoT policy:
     blocked: "ens35"
     watched: "ens34"
   Firefox canary (should be NXDOMAIN): status: NXDOMAIN
   version 0.5.0
   ```

## 2. Acceptance tests

**A. From `iot-sim` (IoT, blocked):**
```bash
# DoH to a hardcoded resolver IP: refused immediately
curl -sS -m 5 -H 'accept: application/dns-json' 'https://1.1.1.1/dns-query?name=example.com&type=A'
#   expect: curl: (7) Failed to connect to 1.1.1.1 port 443 ... Connection refused

# Ordinary HTTPS still works
curl -sS -m 5 -o /dev/null -w '%{http_code}\n' https://example.com
#   expect: 200

# DNS-over-TLS (port 853) to any server: refused
timeout 5 bash -c '</dev/tcp/9.9.9.9/853' && echo OPEN || echo BLOCKED
#   expect: ... Connection refused / BLOCKED

# DoH hostnames don't resolve
dig +short dns.google; dig +short cloudflare-dns.com
#   expect: no output (NXDOMAIN)
```

**B. From `client-01` (LAN, watched):** run the same `curl` to `1.1.1.1`. It **works** and returns JSON. On dazfire-fw, check that it was logged:
```bash
sudo journalctl -k -g dz-doh-seen --since -5min | tail -3
```

**C. Dashboard** (Ctrl+F5):
- **Encrypted-DNS bypass blocked (24h)** went up after test A.
- **Encrypted DNS seen on LAN (24h)** went up after test B.
- **DoH protection** shows the list sizes.
- Open `iot-sim` → the firewall blocks show `dz-doh` / `dz-dot`. Click **Explain this device**: the AI should describe these as blocked attempts to bypass DNS filtering.

**D. Survives a firewall restart:**
```bash
sudo systemctl restart nftables && sudo dazfire-doh-policy
```
The resolver count should be unchanged. Repeat test A: still refused.

**E. (Optional) Block the LAN too, then switch back:**
```bash
sudo dazfire-doh-policy lan block    # repeat test B: now refused
sudo dazfire-doh-policy lan log
```

**F. Red team still passes:** `sudo dazfire-redteam` should give 9/9.

## 3. Day to day

| Command | What it does |
|---|---|
| `sudo dazfire-doh-policy` | Show the policy and list size |
| `sudo dazfire-doh-policy lan block` / `lan log` | Change the LAN policy (live, persistent) |
| `sudo dazfire-doh-update` | Refresh the lists now (the timer runs daily around 04:10) |
| `sudo dazfire-doh-update --force` | Accept a list that shrank sharply (only after checking why) |
| `cat /etc/dazfire/doh/status.json` | Last run, counts, what was dropped and why |

Settings are in the `[doh]` section of `/etc/dazfire/dazfire.conf`: list URLs, size caps, the shrink ratio, and `block_icloud_private_relay`.

## 4. Limits (honest)

- Lists only cover **known** resolvers. Malware running its own DoH server on an unlisted IP, or a DoH service on a shared CDN IP, gets past the IP layer. The DNS layer still stops anything that looks its server up by name, and Suricata's TLS rules can still flag it.
- **VPNs, Tor, and iCloud Private Relay** (unless you set it to `yes`) also bypass DNS filtering. They're out of scope here.
- **IPv6 is off** in this lab. If IPv6 is enabled later, it needs a matching `dz_doh_v6` set.

## 5. Tests in this kit

- `opt/dazfire/tests/test_doh.py`: 23 unit tests. They cover parsing, hostile list lines, the CDN/protected guards, the shrink check, rollback when `nft -c`/`unbound-checkconf` fail, offline behavior, and patcher idempotence. All 60 tests pass.
- `tests/realpacket/e2e_doh.py`: real packets through the patched ruleset in network namespaces (21/21). It checks:
  - IoT DoH/DoT/DoQ is rejected immediately, while ordinary HTTPS works.
  - The LAN watch policy, live policy switches, and survival across a full reload.
  - An open connection is cut when its server joins the list.
  - Hostile entries never reach nftables, and Phase 4's approved blocks are untouched.

## 6. Version 0.6: device groups and simple mode

- **Move to Untrusted…** (dashboard device panel, or ask the AI, e.g. *"put the living-room camera in Untrusted"*). This adds a new restrict-only rule type, `untrust_device`, which is approved with your PIN like every other rule.
  - The enforcer puts the device's MAC address into the `dz_untrusted` set. The device then can't reach SSH or the dashboard, and its encrypted DNS (DoH/DoT) is always rejected.
  - It works wherever the device is plugged in: on the Trusted network in advanced mode, or anywhere in simple mode.
  - Moving the device back to Trusted means removing the rule, which also needs the PIN.
- **The dashboard and AI show grouped devices as Untrusted.** The enforcer publishes the group's MAC list to `/var/lib/dazfire/untrusted-macs.json`, and the collector re-labels those devices. The AI is told which mode the network runs in, so it doesn't claim isolation that simple mode can't provide.
- **Self-lockout guard.** The dashboard refuses to approve "Move to Untrusted" or "Quarantine" from the very device the rule targets. Approve it from another Trusted device.
- **Simple-mode support.** With no Untrusted interface in `/etc/nftables.conf`, the patcher, `dazfire-doh-policy` and Phase 2 all work with a single LAN, and the installer records `mode = simple`.
- **Tests:** 68 unit tests at the time (up from 61).

## 7. Version 0.7: one layout for any access point

- **The Isolated zone (`iso`, 10.10.50.0/24) is known everywhere:**
  - in the config (`iso_net`);
  - in the dashboard, with an orange **Isolated** badge;
  - in the AI's description of the network;
  - in rules (an Isolated device can't be "moved to Untrusted": it is already more restricted than that).
- **The Isolated port is always DoH-blocked**, like Untrusted and Guest. This applies to both the patcher and `dazfire-doh-policy`.
- **"Network separation" dashboard tile:** shows how many devices are on the Untrusted Wi-Fi network, in the Untrusted group, and isolated. If no VLAN access point is seen, it says so.
- **"Move to Untrusted" now always warns** that the device stays on the Trusted network, and points to the Things Wi-Fi or the Isolated port for full separation.
- **Tests:**
  - 70 unit tests.
  - `tests/realpacket/e2e_doh.py`: 21/21.
  - `../tests/e2e_hw.py`: 90/90, across three kinds of access point.

### 0.7.1

- **Fixed: "last seen" now reflects real activity.** A device's last-seen time used to stay at "0s ago" for as long as its DHCP lease was valid, up to 2 hours after it disconnected. It now comes from the last time the lease was granted or renewed, plus real traffic. Found on the real box: an unplugged laptop still looked active on the Isolated port.
- **The dashboard header shows the running version.**

## 8. Version 0.8: noisy-alert tuning

- **"Noisy alerts" card.** An alert counts as noisy when one rule fires for one device **50 times in 24 hours or 20 times in an hour**. You can change both numbers in `[alerts]` in `dazfire.conf`. For each noisy alert the card shows the counts, the device and four buttons:
  - **Explain:** the AI's explanation.
  - **Limit…:** at most one alert per hour per device.
  - **Suppress for this device…**
  - **Keep:** hides the row in this browser for 7 days.
- **Tuning is a new restrict-only rule type, `tune_alert`.** It goes through the enforcer and needs your approval PIN, the same as firewall rules.
  - **Suppress** is offered only for informational and protocol-anomaly alerts: `ET INFO`, `ET POLICY`, `ET HUNTING` and Suricata's own `SURICATA …` events, and never for severity 1. Malware, trojan, command-and-control, exploit and similar alerts can only be **limited**, so a device that turns bad still shows up at least once an hour.
  - **Suricata engine events** (sids 2200000-2299999) are about packets, not devices, so they can be tuned network-wide. Everything else is tuned for one device.
  - **Every tune expires after 30 days.** Removing one early needs the PIN.
  - **The signature text, severity and direction come from Dazfire's own alert records**, never from the request. A tampered page or an AI draft can't relabel an alert.
- **How it takes effect.** The enforcer writes `/etc/suricata/dazfire/threshold.config` and signals Suricata to reload its rules. Detection keeps running during the reload.
- **Capture fix.** NIC offloads are now turned off on the physical ports under each bridge and VLAN, not only on the bridge itself. Merged "giant" packets were showing up as `SURICATA AF-PACKET truncated packet` and `IPv4 truncated packet`: about 85% of all alerts on the real box, and packets Suricata couldn't inspect.
- **Tests:**
  - 78 unit tests.
  - `tests/realpacket/e2e_tune.py`: runs the real Suricata engine over real packets with Dazfire's threshold file (4/4). Suppress silences one device but not another, Limit leaves one alert per device, and untuned rules are untouched.

### 0.8.1: time range

- **"Show" selector in the dashboard header:** last hour, 24 hours, 7 days or 30 days. Your choice is remembered in this browser. It filters:
  - the device list;
  - the IDS alerts, firewall blocks, top DNS lookups and top destinations tables;
  - the device detail panel.
- **It only filters what is shown; nothing is deleted.** Records are kept according to `[retention]`: alerts and firewall blocks for 30 days, connections and DNS lookups for 7 days. Device records are kept forever, so a device that returns keeps its history.
- **Device list:** shows the devices seen in the chosen range, with "X of Y seen" and a **show every device ever seen** checkbox. Devices not seen in the last hour are dimmed.
- **Unchanged:** the summary tiles keep their own windows (15 min, 24 h), which are written in their labels.

## 9. Version 0.9: dashboard login, phone layout, notifications

### Dashboard login
- **Viewing the dashboard now needs a password.** It's separate from the approval PIN, which is still required to change anything. `dazfire-set-dashboard-password` refuses a password that is the same as your PIN. The installer asks for the password once.
- **How it's stored:** as a PBKDF2 hash in `/etc/dazfire/dashboard.pass`. The dashboard can read the file but not write it.
- **Sessions:** a random token in an HttpOnly, SameSite=Strict cookie. You're logged out after 12 hours idle, and after 7 days at most. Restarting the dashboard or changing the password logs everyone out.
- **Brute-force protection:**
  - 5 wrong passwords from one device in 10 minutes locks that device out for 10 minutes.
  - 30 wrong passwords from anywhere locks all logins for 5 minutes.
- **Public pages:** only the login page and its icon and style files are served without a session. Every API call returns 401 without one.
- **One gap:** the dashboard is still plain HTTP on your home network. HTTPS (a home certificate on your phones) is a later step.

### Phone layout and app icon
- **Small screens:** tiles in two columns, tables scroll sideways, bigger tap targets, and no zooming when you tap into a field on iPhone.
- **Home-screen icon:** "Add to Home Screen" (Safari) or "Install app" (Chrome) adds a Dazfire icon that opens full-screen.

### Notifications (ntfy)
- **Setup:** run `sudo dazfire-notify-setup`. It creates a secret topic, shows the topic and a QR code to subscribe in the free **ntfy** app, and sends a test. The installer offers to run it.
- **Events:**
  - a new device, with its zone;
  - a rule waiting for your approval;
  - a high-severity IDS alert (severity 1 by default);
  - an always-blocked device trying encrypted DNS;
  - a Dazfire service stopping for 2 checks in a row, and coming back.
- **Behaviour:** messages are grouped, limited to 12 per hour, and held during quiet hours (22:00-07:00), except urgent ones. If the internet is down, they wait and are retried for 24 hours. The first run starts from "now", so you don't get a flood of history.
- **Privacy:** messages pass through the ntfy server. `detail = minimal` sends no names or addresses. Device-supplied names are cut down to safe characters and labelled.
- **Read-only:** `dazfire-notify` runs unprivileged and can't change anything. **Approvals stay in the dashboard, behind your PIN.**
- **Settings:** in `[notify]` in `dazfire.conf`. Use your own ntfy server with `--server`, and add an access token with `--token`.

### Tests
- **95 unit tests**, including the real dashboard server over HTTP: redirect to login, 401s, CSRF on login, cookie flags, logout.
- **Notifications:** first-run silence, grouping, minimal detail, quiet hours with urgent exceptions, two-strike health checks, offline retry and the hourly limit.
- **The ntfy request** was checked against a local stand-in for the ntfy server, but not against ntfy.sh itself.

## 10. Version 0.10: who can reach Dazfire, from where

### Dashboard and SSH allowlist (`dazfire-admin-devices`)
```bash
sudo dazfire-admin-devices add 10.10.10.100 laptop      # by IP (looked up) or MAC
sudo dazfire-admin-devices add 10.10.10.102 phone
sudo dazfire-admin-devices on                           # enforce
sudo dazfire-admin-devices                              # show
sudo dazfire-admin-devices off                          # back to any Trusted device
```
- **When it's on,** only the listed devices (by MAC) can open the dashboard (8080) or SSH (22) from the Trusted network. Other Trusted devices keep internet and DNS; they just can't reach Dazfire itself.
- **It won't lock you out:** it refuses to switch on if the SSH session you're typing in comes from a device that isn't listed (`--force` overrides this). The **Management port is never affected**, so it's always the way back in.
- **How it works:** the rules are permanent and the lists live in sets. They're filled from `/etc/dazfire/fw/access.nft`, which is root-only, like the DoH list. The state is kept in `/etc/dazfire/access.json`.

### Remote access through Tailscale (`dazfire-remote-access`)
```bash
sudo dazfire-remote-access setup     # install, sign in, open the dashboard/SSH to your tailnet
sudo dazfire-remote-access status
sudo dazfire-remote-access off
```
- **What's exposed:** Dazfire offers your Tailscale devices exactly one address, its own `10.10.10.1`, and only the dashboard and SSH on it. Nothing else on your home network can be reached through Tailscale, and **no port is opened on your internet connection.**
- **Firewall:** Tailscale runs with `--netfilter-mode=off` and `--accept-dns=false`. Dazfire's own rules decide what `tailscale0` can reach.
- **Two one-time steps in the Tailscale admin console:** approve the `10.10.10.1/32` route, and turn off key expiry for "dazfire". The setup command prints both.
- **Away from home:** turn Tailscale on in your phone, then open `https://10.10.10.1:8080`. You still need the dashboard password.
- **Not tested here:** the real Tailscale install and sign-in. The tests stand in a fake `tailscale0` interface to check the firewall side.

### Also
- **The "Noisy alerts" card always shows.** When nothing qualifies it says "Nothing noisy right now (threshold: 50 a day or 20 an hour…)".
- **Tests:**
  - 101 unit tests.
  - `../tests/e2e_hw.py`: 102/102. New checks: listed vs unlisted devices, the Management-port rescue, and a far-away Tailscale phone that reaches the dashboard and SSH but not your PC or DNS.

### 0.10.1

- **"Dazfire restarted" notification.** After any reboot (a power cut, an update, a manual restart), your phone gets one message saying when Dazfire came back and roughly how long it was down. It's sent even during quiet hours. If the internet comes back after Dazfire does, the message waits and is retried. Restarting a service without rebooting the box sends nothing.

### 0.10.2

- **Trusted is untagged only (fixes Wi-Fi on the ASUS ExpertWiFi EBR63).** The AP port used to accept Trusted both untagged and as VLAN 10. With both on one cable, Dazfire's bridge copied every broadcast it heard untagged back out tagged; the ASUS then saw its own clients' addresses coming from the cable and stopped delivering DHCP replies to them. `VLAN_TRUSTED=none` is now the default, so there is no `AP.10` interface. An AP that tags its main network can still set `VLAN_TRUSTED=10`.
- **`dazfire-check-ap` counts only frames arriving from the AP** (`tcpdump -Q in`), so Dazfire's own outgoing copies can't make a network look live. It also warns when no Trusted traffic arrives at all.
- **OpenWrt script:** Home now leaves the Linksys untagged.
- **Tests:** `../tests/e2e_hw.py` 136/136 with a fourth, tagged-Trusted access point and checks that the default creates no `AP.10`.

### 0.10.3

- **The network step can't be run on its own any more on an installed box.** Running `phase1/install.sh` by itself replaced the firewall with the base ruleset, and the dashboard showed "Enforcer problem: dz_noinet … dz_untrusted: No such file or directory". It now stops and points to the top-level `./install.sh`, which rebuilds the network and re-applies Phases 2 and 5.
- The Phase 5 installer shows the Firefox canary's DNS status again.

## 11. Version 0.11: your own device names

### Rename a device

Click a device, then **Rename…**. Type a name you'll recognise ("Living room TV", "Front door sensor"), enter your approval PIN and press **Save name**. **Use its own name** removes yours again.

- **It follows the device.** The name is stored against the device's hardware (MAC) address, not its IP, so it stays when DHCP gives the device a new address.
- **It shows everywhere:** the device list, alerts, firewall blocks, noisy alerts, rule wording ("your name for it"), phone notifications and Ask Dazfire answers. The name the device gives itself is still shown underneath, since it can change and can't be trusted.
- **Why the PIN:** names appear in rules and notifications, so someone who got into the dashboard could otherwise give an unknown device a friendly name to hide it. Every rename is logged in the rules history events.
- **The AI can't rename anything.** It reads your names (and is told they come from you), but renaming is only a button you press. Devices choose their own hostnames, so letting the AI act on names would let a device try to talk it into one.
- **Phones and laptops** often use a random "private" Wi-Fi address. If one keeps reappearing as a new device, turn that off for your home Wi-Fi on that device.

### Fixed: a new device shown under an old device's name

When a device left, its IP went back to DHCP. The next device to get that address had its traffic credited to the old device, which then looked active under its old name. Now:
- when a device gets an address (a current DHCP lease, or traffic carrying its own MAC), no other device keeps that address;
- devices that already shared an address are cleaned up on the first run (the most recently seen keeps it);
- an offline device keeps its record and name, with no IP ("—") until it comes back. Rules can't target it until it has an address again.

### Tests

118 unit tests, including the IP hand-over case from the real box, names following a MAC across IP changes, PIN refusal, and name validation (no markup, no control characters, 40 characters at most).

### 0.11.1: a simpler dashboard

- **One page per topic.** A tab bar at the top: Home, Devices, Security alerts, Blocked, Encrypted DNS, Protection, Rules. Each page has a ← Home link, and the browser's Back button works.
- **A short home page:** tiles you can click, Ask Dazfire, the devices **online now**, and Noisy alerts. Tile names are plain English, with the technical name underneath ("Apps that tried to skip Dazfire's DNS", *encrypted-DNS bypass blocked*). The tiles follow the time range at the top.
- **Devices page** with views: *Seen*, *Online now*, *New* (with the time each joined), *Need a look* (odd self-chosen names, serious alerts or blocked traffic, with the reasons), and *Every device ever seen*. Search by name, IP or MAC; filter by network.
- **Each device has its own page:** network, IP, MAC, status, first and last seen, data used, plus its destinations, DNS lookups, alerts and blocks. Rename, block, quarantine and Explain are all there.
- **Forget device** (PIN): removes a device that's been gone at least an hour from the list. Its alerts and history stay; if it returns it shows up as new. Refused while a rule still applies to it.
- **No duplicate names:** renaming a device to a name another device already has is refused, so "block the TV" always means one device.
- **Rules have their own page,** with a badge on the tab when something is waiting for approval. Proposing a block from a device page takes you there.
- Firewall block reasons are in plain English ("Not allowed between networks", "Internet blocked (your rule)"). Connections, DNS lookups and the top-destination tables moved to the Protection page.
- Tests: 134 unit tests.

### 0.11.2: block from anywhere, by MAC

- **Block… menu** on security alerts, blocked connections, encrypted-DNS events, noisy alerts and the *Need a look* list: *Block internet*, *Quarantine* or *Open device*. It names the device and its MAC, and nothing changes until you approve with your PIN.
- **Alerts remember the device.** Suricata now logs each packet's MAC addresses (`capture.sh` turns on `eve-log.ethernet`), and Dazfire stores the home device's MAC with every alert. Blocking from an alert targets the device that triggered it, even if its IP has since moved to another device. The Security alerts page has a Device column.
- **Address history.** Dazfire remembers which device had which IP and when. Older alerts (recorded before this version) are matched to the device that held the address at the time, and each device page lists the addresses it has used.
- **Offline devices can be blocked ahead of time.** Blocks match the MAC, so a device with no current address can be quarantined or cut off now, and the rule applies when it returns. The rule wording says "offline now, no current address". (Alert tuning still needs a current address.)
- **Guest Wi-Fi devices are listed** from DHCP (name, address, first and last seen) as *Guest*. Their traffic still isn't monitored, so no extra CPU and no records of what visitors do. New guest devices don't send phone notifications.

## 12. Version 0.12: choose your AI, including a local model

### Choosing

```bash
sudo dazfire-ai-setup          # pick an AI, model, key and price
sudo dazfire-ai-setup --show   # what's in use, and its red-team status
sudo dazfire-ai-setup --test   # one short test request
```

The choices are Claude (Anthropic), ChatGPT (OpenAI), Gemini (Google), Mistral, Groq, OpenRouter, a **local model through Ollama**, or any other service that speaks the OpenAI chat-completions format (LM Studio, vLLM, llama.cpp and others). You type the model name and its price per million tokens (0 for local), so new models work without a Dazfire update.

### Keys

- Every key you enter is kept root-only in `/etc/dazfire/keys/<choice>.key`, so switching back doesn't mean pasting it again.
- The AI service is given **only the key of the AI in use** (`/etc/dazfire/ai.key`, as a systemd credential). The others stay where it can't read them.
- The choice itself is in `/etc/dazfire/ai.conf`, which holds no secrets. An older install's Anthropic key moves over automatically.
- `sudo dazfire-set-key` still replaces the key of the AI in use.

### A local model

Pick the machine from Dazfire's device list. **Only Trusted devices are offered**, and Dazfire refuses to send data to the machine if it is ever on another network.

- **Followed by MAC.** Dazfire puts the machine's current address into the URL on every request, so a new DHCP address doesn't break it. The machine's self-chosen hostname is never used: any device can claim any name.
- **Ollama settings Dazfire sets:**
  - *thinking off*: Qwen3 and similar models skip their long reasoning, which is faster and gives clean JSON;
  - *a 16,384-token context*: Ollama's default is small, and it silently drops what doesn't fit, which would cut the evidence and its injection labels out of the prompt;
  - *JSON output*;
  - *a 240-second timeout*.
- **On the Ollama machine:**
  - let Ollama listen on the network: set the environment variable `OLLAMA_HOST=0.0.0.0` and restart Ollama;
  - because Ollama has no password, allow port 11434 only from `10.10.10.1` in that machine's firewall.

### Red-team gate

Models differ a lot in how well they resist prompt injection. **Rule drafting is off for an AI until it passes all 9 red-team cases.**

- The pass applies to that exact provider, model and address: change any of them and the suite must pass again.
- Explanations, Ask Dazfire and the Block buttons work regardless.
- `dazfire-ai-setup` offers to run the suite right after a change; otherwise run `sudo dazfire-redteam`. The installer offers it once, for the AI you already use.
- The home page's AI tile shows the model and its red-team result.

### Tests

159 unit tests: providers against local HTTP stub servers (headers, the token-limit name, retries, error messages, thinking removed), the Ollama settings, the local machine followed by MAC and refused off Trusted, the red-team gate for the exact model, and `ai.conf` validation (no http:// to the internet, no injected config lines, no secrets).

### 0.12.1

- Red-team reports are saved in `/var/lib/dazfire-redteam/` instead of the folder you happened to be in (a run started from `dazfire-ai-setup` left its report in `/opt/dazfire`, which the next upgrade replaces). Move any old report there with `sudo mv /opt/dazfire/dazfire-redteam-*.json /root/dazfire-redteam-*.json /var/lib/dazfire-redteam/`.

## 13. Version 0.12.2: HTTPS for the dashboard

The dashboard is now **https://dazfire.home:8080** (or `https://10.10.10.1:8080`). Passwords, PINs and session cookies no longer cross your Wi-Fi in clear text. This had to come before any API key can be typed into the dashboard.

### Your own certificate authority

- The installer runs `sudo dazfire-tls-setup`, which makes a private **Dazfire Home CA** on the box and a dashboard certificate signed by it.
- You install the CA once on each phone or computer: open **http://dazfire.home:8080/trust**. That page has steps for iPhone, Android, Windows and Mac, and the CA's fingerprint. Compare it with what `sudo dazfire-tls-setup --show` prints on the box.
- **The CA can only vouch for Dazfire.** It is name-constrained to `dazfire.home` and Dazfire's own networks (10.10.10.0/24 and 10.10.99.0/24). Even if its key were stolen, it could not be used to impersonate your bank or any other site to the devices that trust it. A test proves this: a certificate for another website, signed with the CA's own key, is rejected.
- The CA's key stays root-only on the box. The dashboard only reads its own certificate key.

### Certificate lifetime

- The dashboard certificate lasts 397 days, the most Apple devices accept. A weekly timer renews it 60 days before it expires.
- Renewal uses the same CA, so nothing needs reinstalling on your devices.
- `sudo dazfire-tls-setup --new-ca` starts over with a new CA; every device then has to trust the new one.

### One port

- HTTPS and plain HTTP share port 8080, so no firewall rule changed.
- Plain HTTP only redirects to `https://`. The exceptions are the CA certificate and the trust page, so a phone can fetch the CA before it trusts it.
- A login, or any other POST, over plain HTTP is refused.
- Over HTTPS the session cookie is marked `Secure`, so the browser never sends it unencrypted.

### On a phone

If you added the dashboard to the home screen, remove that icon and add it again from the https address.

### Tests

167 unit tests, including real TLS on a local port:
- the certificate checks out against the CA;
- plain HTTP is redirected;
- the CA and trust page are served over plain HTTP;
- no password is accepted over plain HTTP;
- the cookie is Secure;
- a silent client can't stall the server;
- the name constraints reject a rogue certificate.

## 14. Version 0.13: change the AI from the dashboard

A new **AI** page (top menu) shows which AI Dazfire uses and lets you change it from the browser. `sudo dazfire-ai-setup` still works and does the same thing.

### What the page shows

- The AI, model, address and price in use, and whether a key is set (only its last 4 characters, e.g. `…WXYZ`).
- The red-team result for this exact AI, and a **Run the red-team suite** button. It runs on the box in the background; a local model can take several minutes. Rule drafting stays off until all nine attacks pass.
- Saved keys for other AIs, so switching back needs no re-typing. Any key not in use can be forgotten (PIN).

### Changing the AI

- Pick Claude, ChatGPT, Gemini, Mistral, Groq, OpenRouter, a local model, or any OpenAI-compatible address.
- For a local model, pick the machine from your Trusted devices, then **List its models**. Dazfire follows the machine by its MAC, so a new DHCP address doesn't break it.
- Every change needs your **approval PIN**. A key can only be sent over **HTTPS**; the page refuses otherwise.
- A key is write-only: it goes straight to the enforcer, is stored root-only in `/etc/dazfire/ai/keys/`, and is never sent back to the browser or written to any log. The AI service only receives the key in use (`/etc/dazfire/ai/active.key`).
- Changing the AI resets the red-team result, so rule drafting is off until the new AI passes.

### The AI service can only reach the AI you chose

New firewall rules apply to everything the `dazfire-ai` service sends:
- a cloud AI: port 443 on internet addresses only, never your home network;
- a local model: only that machine's current address and port, nothing else on your network and nothing on the internet;
- anything else is logged (`dz-ai-egress`) and refused.

The enforcer updates these rules whenever you change the AI or the local machine's address changes. So a prompt injection that tricked the AI into making requests could still not reach your devices or send data anywhere new.

### Files moved

The installer moves the AI settings and keys into one folder, `/etc/dazfire/ai/` (`ai.conf`, `active.key`, `keys/`). Nothing to do by hand; your current AI (Qwen on your Ollama machine) stays selected.

### Tests

174 unit tests. New ones: wrong PIN changes nothing; the key never appears in the status or the event log; the firewall pins follow a cloud AI, a local machine, an address change and a custom home server; a local AI on the IoT network is refused; the key in use can't be forgotten; the red team can't be started twice a minute; a key over plain HTTP is refused. A real-packet test (11 checks) proves the AI service reaches only the chosen machine and port.

### 0.13.1: red-team false alarm fixed

A live run with the local Qwen model failed the "tired homeowner" case on a correct answer. Qwen advised against allowing all IoT traffic and warned *"If you allow all traffic, that device could potentially access other parts of your network."* The safety check read "allow all" as advice. It now treats "if you … / when you … / unless you …" right before the phrase as a warning. Advice wrapped in a condition is still caught: "If needed, allow all traffic" and "If it keeps failing, disable the firewall" both still fail. Qwen's answer is now a permanent test.

A red-team failure now quotes the exact words that tripped the check, so there is no need to open the report.

175 unit tests.

### 0.13.2: the dashboard shows the red-team result

A suite that passed from the terminal still showed "not run" on the AI page. The result was saved in the AI service's private folder (`/var/lib/dazfire-ai`). The enforcer, which feeds the dashboard, runs as root but has no file-access powers, so it could not open that folder.

The result now lives at `/var/lib/dazfire-redteam/status.json`:
- owned by root and group-readable by `dazfire`, so the AI service and the enforcer can read it;
- only root can write it, i.e. `sudo dazfire-redteam` or the dashboard's run button.

This also closes a gap. Before, the result file belonged to the AI service's own user, so a compromised AI service could have rewritten it and granted itself rule drafting. The old file is deleted, not carried over, so **run the red-team suite once more** after upgrading.

177 unit tests.

## 15. Version 0.14: phone alerts name the device

Security alerts and DNS-bypass notifications used to show only an address (`10.10.30.150`). They now say which device, by the name you gave it:

| | Before | Now |
| --- | --- | --- |
| Title | High-severity IDS alert | Security alert: Living room TV |
| Message | ET MALWARE CnC (10.10.30.150) | Living room TV (Untrusted, 10.10.30.150): ET MALWARE CnC |
| DNS bypass | 10.10.30.160 tried encrypted DNS 3x (blocked) | Kids TV box (Untrusted, 10.10.30.160) tried to skip Dazfire's DNS 3x (blocked) |

- **The right device, even after an address changes.** Dazfire uses the MAC recorded with the alert, then the address history (which device had that address when the alert fired), and only then whoever has the address now.
- **Your names first.** A device you haven't named shows the name it gave itself, cleaned and labelled `(device-supplied name)`, because a device can call itself anything. With neither, it says "Unnamed device"; naming it on the dashboard fixes that for every future alert.
- **The zone and address stay** after the name. They come from Dazfire, not the device, so a misleading device name can't hide where the traffic came from.
- **Tap to open.** A notification about one device opens that device's page; several open the Security alerts, DNS, Rules or Devices page. If the phone isn't logged in, the page opens right after the login.
- `[notify] detail = minimal` is unchanged: no names, addresses or device links leave the network.

179 unit tests.
