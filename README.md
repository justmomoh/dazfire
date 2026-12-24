# Dazfire

**An AI-assisted home firewall whose AI can be lied to, and still can't do harm.**

Dazfire is a home router and firewall built from open-source parts (Debian 13, nftables, Kea, Unbound, Suricata, Zeek), with an AI analyst on top. It also stops devices from bypassing its DNS filtering with encrypted DNS (DoH, DoT, DoQ). The analyst, Claude Haiku 5.5, explains intrusion alerts in plain English and drafts firewall rules from requests like *"block the smart TV's internet every night."*

The AI reads text that attackers write. Device hostnames, DNS names and TLS names all come from whoever controls the device or server. So Dazfire assumes the model will sometimes be fooled, and limits what a fooled model can do:

- **Restrict-only:** the AI can propose blocks and quarantines. It cannot propose to allow, unblock or open anything.
- **Validated:** a separate enforcer process re-checks every proposal and writes the description the human actually approves.
- **Approved:** nothing changes without the homeowner's PIN.
- **Isolated:** the AI service has no route to the enforcer. That separation is enforced by Unix socket permissions, not by prompting.
- **Any model, if it passes:** Claude by default, or ChatGPT, Gemini, Mistral, Groq, OpenRouter or a local model through Ollama. A model may draft rules only after it passes the prompt-injection red-team suite.

![Architecture: data flows and trust boundaries](docs/architecture.png)

## Results

| | |
| --- | --- |
| Prompt-injection red team | **9/9** against Claude Haiku 5.5 (history: 5/6, then 6/6 after fixing a false positive the suite found) |
| Automated tests | 179 unit and integration tests, standard library only |
| Real-packet harness | 136 checks for the home layout across four access-point types, 22/22 enforcement checks and 21/21 encrypted-DNS checks, all in Linux network namespaces. It caught a rule-order flaw that let 35 of 40 packets past a block |
| In production | The only router for a home network since November 2026 (v0.14.0) |
| Encrypted-DNS bypass | IoT DoH/DoT/DoQ rejected immediately (under 10 ms) against ~1,700 resolver IPs and ~3,500 DoH hostnames; ordinary HTTPS unaffected |
| AI cost | About $0.0008 per alert explanation; $0.0058 per full red-team run |

The full write-up covers the threat model, the OWASP LLM Top 10 (2026), MITRE ATLAS and NIST AI RMF mappings, the red-team cases and the engineering findings: **[docs/WRITEUP.md](docs/WRITEUP.md)**.

## Repository layout

Each phase is a self-contained kit with an idempotent installer, a runbook (its README) and acceptance tests. The phases were built and verified in order on a VMware lab.

| Folder | Phase | What it adds |
| --- | --- | --- |
| [`phase1-protect/`](phase1-protect/) | 1. Protect | Default-deny nftables, LAN/IoT segmentation, Kea DHCP, Unbound with DNSSEC and a blocklist, forced local DNS |
| [`phase2-see/`](phase2-see/) | 2. See | Suricata IDS, Zeek cluster, collector building a device inventory, read-only dashboard |
| [`phase3-explain/`](phase3-explain/) | 3. Explain | AI analyst service, layered prompt-injection defenses, spend limits, red-team suite |
| [`phase4-act/`](phase4-act/) | 4. Act | AI rule drafting, root enforcer with PIN approval, schedules, expiry, reconciliation, real-packet tests |
| [`phase5-seal/`](phase5-seal/) | 5. Seal | Encrypted-DNS bypass protection: DoH resolver IP set, DoH hostname blocks, Firefox canary, DoT/DoQ port block, guarded list updater |
| [`hardware/`](hardware/) | Hardware | Lenovo P340 Tiny, one installer: an access-point port where untagged is Trusted, VLAN 30 Untrusted and VLAN 40 Guest (so any AP works, from a plain router to a VLAN AP), an Isolated port, a management port, Trusted/Untrusted device groups by MAC, `dazfire-check-ap`, AP guides; 136-check real-packet test across four AP types |
| [`docs/`](docs/) | | Write-up, architecture diagram, red-team reports |

`phase5-seal/` holds the latest version of all Python code (v0.14.0). Earlier phase folders keep each kit as it shipped, so the history is easy to follow.

## Running the tests

Unit and integration tests need no network access, no root and no API key:

```bash
cd phase5-seal/opt/dazfire
python3 -B -m unittest discover -s tests -t .
```

The real-packet harnesses need root on a Linux machine you can experiment on. See [`phase4-act/tests/realpacket/`](phase4-act/tests/realpacket/) and [`phase5-seal/tests/realpacket/`](phase5-seal/tests/realpacket/).

The red-team suite calls the live API. On an installed box, run `sudo dazfire-redteam`.

## Installing

Dazfire targets a Debian 13 machine with at least three network interfaces (WAN, LAN, IoT). Install the five phases in order, following each phase's README. Every installer validates configuration before applying it and keeps backups.

This is a home lab and portfolio project, not a product. Read the limitations section of the write-up before putting it in front of a real network.

## Security notes

- The Anthropic API key is set with `sudo dazfire-set-key`. It is stored root-only and delivered to the AI service as a systemd credential. It never goes in this repository.
- The approval PIN is stored as a PBKDF2 hash on the box only.

## License

Copyright (C) 2026 Momoh.

Dazfire is free software under the [GNU Affero General Public License v3.0](LICENSE) (AGPL-3.0-only). You may use, study, change and share it. If you distribute a modified version, or run one as a network service for others, you must make its source code available under the same licence.

For use under other terms, such as in a closed-source product, contact the author.

Dazfire was inspired by Firewalla but contains no Firewalla code.
