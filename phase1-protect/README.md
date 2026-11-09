# Dazfire — Phase 1: Core Router & Firewall (VMware lab)

**Goal:** a Debian VM that routes, firewalls, hands out DHCP, filters DNS, and
isolates an IoT segment, built in VMware Workstation on the lab desktop
(i7-4770, 32 GB). No Firewalla code is used; everything here is original
config on top of open-source components.

| Component | Role |
|---|---|
| nftables | Default-deny firewall, NAT, IoT isolation, DNS hijack, dynamic block/quarantine sets |
| Kea DHCPv4 | Addresses for LAN (10.10.10.0/24) and IoT (10.10.30.0/24) |
| Unbound | Local recursive, DNSSEC-validating resolver + blocklist |
| dazfire-blocklist-update | Validated, rollback-safe blocklist updater (weekly timer) |

```
  Internet ── VMnet8 (NAT) ── [ens33 WAN]
                               dazfire-fw  (Debian 13)
           VMnet2 LAN ──────── [ens34 10.10.10.1]
           VMnet3 IoT ──────── [ens35 10.10.30.1]

  LAN → Internet ✔   LAN → IoT ✔   IoT → Internet ✔   IoT → LAN ✘   WAN → anything ✘
```

---

## 1. VMware networks (Edit → Virtual Network Editor, "Change Settings" as admin)

| VMnet | Type | Subnet (VMware) | VMware DHCP | Host adapter |
|---|---|---|---|---|
| VMnet8 | NAT | (leave default) | **On** | leave |
| VMnet2 | Host-only | 10.10.10.0 /24 | **Off** | **Uncheck** "Connect a host virtual adapter" |
| VMnet3 | Host-only | 10.10.30.0 /24 | **Off** | **Uncheck** |

Unchecking the host adapter keeps the Windows host off the lab segments, so
only Dazfire controls them.

## 2. Create the VMs

| VM | OS | vCPU / RAM / Disk | Adapters |
|---|---|---|---|
| **dazfire-fw** | Debian 13 netinst | 2 / 4 GB / 40 GB | 1: VMnet8, 2: VMnet2, 3: VMnet3 |
| **client-01** | Ubuntu Desktop 24.04 | 2 / 4 GB / 30 GB | 1: VMnet2 |
| **iot-sim** | Debian netinst or Alpine | 1 / 1 GB / 10 GB | 1: VMnet3 |

Debian install for `dazfire-fw`: during "Software selection" untick the desktop,
tick only **SSH server** and **standard system utilities**. When asked which
interface is primary, pick the first one (VMnet8).

Note: `client-01` and `iot-sim` won't get an address until Dazfire is running.
That's expected. Install their OS with the network disconnected, or connect
them to VMnet8 temporarily during installation, then switch back.

**Snapshot all three VMs now** ("clean install").

## 3. Copy this folder to dazfire-fw

Easiest from the VM console after install (WAN works via VMnet8):

```bash
sudo apt install -y unzip
# transfer dazfire-phase1.zip using any method, e.g. a temporary
# shared folder, or: python3 -m http.server on the host + wget in the VM
unzip dazfire-phase1.zip && cd dazfire-phase1
```

## 4. Install

```bash
ip -br link            # confirm NIC names (ens33/ens34/ens35?)
sudo ./install.sh      # from the VM CONSOLE, not SSH
```

If your names differ (VMware commonly gives `ens33 ens36 ens37`), edit them in:
`etc/network/interfaces`, `etc/nftables.conf` (the `define` lines),
`etc/kea/kea-dhcp4.conf` (3 places).

The installer backs up every file it replaces to `/root/dazfire-backup-*/`,
validates all configs before applying, and stops on any error.

## 5. Acceptance tests

Phase 1 is done when every row passes.

**On dazfire-fw**
```bash
systemctl is-active nftables unbound kea-dhcp4-server   # active x3
sudo nft list ruleset | head -40
dig @127.0.0.1 debian.org +short                         # returns IPs
dig @127.0.0.1 doubleclick.net                           # status: NXDOMAIN (blocked)
dig @127.0.0.1 dnssec-failed.org | grep status           # SERVFAIL (DNSSEC working)
```

**On client-01 (LAN)**
| Test | Command | Expected |
|---|---|---|
| Got DHCP lease | `ip -br addr` | 10.10.10.1xx |
| Internet | `ping -c3 1.1.1.1` / open a website | works |
| DNS via Dazfire | `resolvectl status` | DNS 10.10.10.1 |
| Ad domain blocked | `dig doubleclick.net` | NXDOMAIN |
| DNS hijack works | `dig @8.8.8.8 doubleclick.net` | still NXDOMAIN (forced to Dazfire) |
| LAN → IoT allowed | `ping 10.10.30.1xx` (iot-sim's IP) | replies |
| SSH to router | `ssh user@10.10.10.1` | works |

**On iot-sim (IoT)**
| Test | Command | Expected |
|---|---|---|
| Got DHCP lease | `ip -br addr` | 10.10.30.1xx |
| Internet | `ping -c3 1.1.1.1` | works |
| **IoT → LAN blocked** | `ping 10.10.10.1xx` (client-01's IP) | **100% loss** |
| **IoT → router SSH blocked** | `nc -zv 10.10.30.1 22` | **fails** |

Then on dazfire-fw, see the block that was logged:
```bash
sudo journalctl -k -g 'dz-fwd-drop' -n 5
```

**Quarantine test (the hook Dazfire's AI will use later):**
```bash
# on dazfire-fw — quarantine iot-sim by MAC (find it: ip neigh)
sudo nft add element inet filter dz_quarantine '{ aa:bb:cc:dd:ee:ff }'
# iot-sim: ping 1.1.1.1 now fails
sudo nft delete element inet filter dz_quarantine '{ aa:bb:cc:dd:ee:ff }'
```

**Snapshot dazfire-fw** ("phase1-working").

## 6. Troubleshooting

| Symptom | Check |
|---|---|
| Client gets no IP | `journalctl -u kea-dhcp4-server -n 50`; VMware DHCP really off on VMnet2/3? Interface names correct? |
| Client has IP, no internet | `sysctl net.ipv4.ip_forward` = 1; `nft list table ip nat`; can dazfire-fw itself `ping 1.1.1.1`? |
| DNS fails | `unbound-checkconf`; `journalctl -u unbound -n 50`; `ss -lunp | grep :53` |
| Locked out after a rule change | Use the VM console; `sudo nft flush ruleset` gives you a temporary allow-all; or revert snapshot |
| Blocklist update fails | `sudo dazfire-blocklist-update` (verbose); WAN reachable? |

## 7. Design notes (for the portfolio write-up)

- **Default deny** on input and forward; every drop is rate-limited-logged
  with a `dz-*` prefix so Phase 2 can parse them.
- **Segmentation:** IoT can reach the internet but never initiate to LAN or
  manage the router.
- **DNS enforcement:** plain DNS to any server is DNAT'd to Unbound, so
  hardcoded resolvers can't bypass filtering. (DoH/DoT bypass is handled later.)
- **Dynamic control plane:** `dz_block_v4` and `dz_quarantine` nft sets are
  the *only* interface the future AI/policy engine gets for enforcement:
  it adds or removes elements in validated sets, and never writes raw rules.
- **Untrusted input handling, starting now:** the blocklist updater treats
  third-party lists as hostile: strict hostname validation (blocks config
  injection), size caps, `unbound-checkconf` before swap, automatic rollback.
  DHCP hostnames in Kea's lease file are flagged as attacker-controlled for
  the AI phases.

## 8. Next: Phase 2 (Visibility)

Suricata + Zeek on the LAN/IoT interfaces → device inventory + flow database
→ first Dazfire dashboard.
