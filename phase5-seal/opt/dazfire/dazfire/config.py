"""Configuration loader (/etc/dazfire/dazfire.conf, INI format)."""
import configparser
import ipaddress
import os

DEFAULT_PATH = os.environ.get("DAZFIRE_CONF", "/etc/dazfire/dazfire.conf")

DEFAULTS = {
    "paths": {
        "db": "/var/lib/dazfire/dazfire.db",
        "kea_leases": "/var/lib/kea/kea-leases4.csv",
        "zeek_logs": "/opt/zeek/logs/current",
        "suricata_eve": "/var/log/suricata/eve.json",
    },
    "network": {
        "lan_if": "ens34",
        "iot_if": "ens35",
        "lan_net": "10.10.10.0/24",
        "iot_net": "10.10.30.0/24",
        "iso_net": "10.10.50.0/24",       # Isolated port (0.7): internet only
        "guest_net": "10.10.40.0/24",     # Guest Wi-Fi (0.11.2): listed from DHCP only, not monitored
        "router_ips": "10.10.10.1,10.10.30.1,10.10.50.1",
        "router_macs": "",
        # simple   = one flat network (any Wi-Fi router in AP mode); groups by MAC
        # advanced = separate Trusted/Untrusted/Guest networks (VLAN access point)
        "mode": "advanced",
        # DHCP search domains: "x.com.lan.dazfire.home" is a resolver retry, not a real lookup
        "search_domains": "lan.dazfire.home,iot.dazfire.home,iso.dazfire.home",
    },
    "web": {"bind": "10.10.10.1", "port": "8080",
            # Host headers accepted (DNS-rebinding protection); any port
            "allowed_hosts": "10.10.10.1,fw.dazfire.home,dazfire.home,localhost,127.0.0.1",
            # Dashboard login (0.9): PBKDF2 hash, set with dazfire-set-dashboard-password
            "password_file": "/etc/dazfire/dashboard.pass",
            # HTTPS (0.12.2): auto = use it when dazfire-tls-setup has made a certificate.
            # The same port answers both: HTTPS, and plain HTTP that is only redirected.
            "tls": "auto",
            "tls_cert": "/etc/dazfire/tls/server.crt",
            "tls_key": "/etc/dazfire/tls/server.key",
            "tls_ca": "/etc/dazfire/tls/ca.crt"},
    "ai": {
        # 0.12: choose with sudo dazfire-ai-setup, which writes /etc/dazfire/ai.conf
        "preset": "claude",               # see dazfire/ai/presets.py
        "provider": "anthropic",          # anthropic | openai (OpenAI-compatible) | ollama | offline
        "model": "claude-haiku-5-5",
        "api_url": "https://api.anthropic.com/v1/messages",
        # A local model: the MAC of the machine running it. Dazfire puts that machine's
        # current address where the URL says {device}, so a DHCP change doesn't break it.
        # Only a device on the Trusted network is accepted.
        "endpoint_mac": "",
        "token_param": "max_tokens",      # OpenAI's newer models want max_completion_tokens
        "num_ctx": "16384",               # Ollama context window (its default is too small)
        # Rule drafting only for a model that passed the red-team suite (sudo dazfire-redteam)
        "redteam_required": "yes",
        # 0.13.2: root-owned, group dazfire. The AI service and the enforcer can read it;
        # only root (sudo dazfire-redteam or the dashboard's run) can write it.
        "redteam_status_file": "/var/lib/dazfire-redteam/status.json",
        "max_tokens": "4000",
        "timeout": "90",
        "max_calls_per_hour": "30",
        "daily_budget_usd": "1.00",
        # USD per million tokens; check current pricing for your model
        "price_in_per_mtok": "0.10",
        "price_out_per_mtok": "0.50",
        "socket": "/run/dazfire-ai/ai.sock",
        "state_db": "/var/lib/dazfire-ai/ai.db",
    },
    "enforcer": {
        "socket": "/run/dazfire-enforcer/ctl.sock",
        "state_db": "/var/lib/dazfire-enforcer/rules.db",
        "pin_file": "/etc/dazfire/approval.pin",
        "unbound_rules_file": "/etc/unbound/unbound.conf.d/zz-dazfire-rules.conf",
        # MACs in the Untrusted group, written by the enforcer for the collector
        "groups_file": "/var/lib/dazfire/untrusted-macs.json",
        # Device names chosen by the owner (0.11), written by the enforcer for the collector
        "names_file": "/var/lib/dazfire/device-names.json",
        # Approved IDS alert tuning (0.8), read by Suricata
        "threshold_file": "/etc/suricata/dazfire/threshold.config",
        "reconcile_interval": "15",
        "max_active": "200",
        "max_pending": "20",
        "pending_ttl_minutes": "30",
        # Never blockable: Dazfire's own updates, the AI API, time, local names
        "protected_domains": "dazfire.home,local,localhost,anthropic.com,debian.org,opensuse.org,"
                             "emergingthreats.net,githubusercontent.com,ntp.org,arpa",
    },
    "doh": {
        # Encrypted-DNS (DoH/DoT/DoQ) bypass protection, Phase 5.
        # iot: always blocked. lan: "log" (watch only) or "block".
        "lan_policy": "log",
        "ip_sources": "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/ips/doh.txt",
        "domain_sources": "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/doh-onlydomains.txt",
        # Apple iCloud Private Relay also bypasses local DNS. Blocking it makes
        # Apple devices show "Private Relay unavailable on this network".
        "block_icloud_private_relay": "no",
        "max_ips": "20000",
        "max_domains": "50000",
        # Refuse an update that shrinks the IP list below this fraction of the last one
        "min_keep_ratio": "0.5",
        "state_dir": "/etc/dazfire/doh",
        "unbound_file": "/etc/unbound/unbound.conf.d/zz-dazfire-doh.conf",
    },
    "alerts": {
        # An alert becomes "noisy" (the dashboard offers Tune...) when one rule fires
        # this often for one device: per_day in 24 h, or per_hour in the last hour.
        "noisy_per_day": "50",
        "noisy_per_hour": "20",
    },
    "notify": {
        # Phone notifications through ntfy (0.9). Set up with: sudo dazfire-notify-setup
        "enabled": "no",
        "server": "https://ntfy.sh",
        "topic_file": "/etc/dazfire/notify.topic",     # secret-ish: whoever knows it can read
        "token_file": "/etc/dazfire/notify.token",     # optional access token (own ntfy server/account)
        "detail": "normal",                            # normal | minimal (no names or addresses)
        "quiet_hours": "22:00-07:00",                  # held until morning, except urgent ones; empty = off
        "events": "new_device,approval,ids,doh,health",
        "ids_min_severity": "1",                       # notify for IDS alerts at this severity or worse
        "max_per_hour": "12",
        "interval": "60",
        "click_url": "https://dazfire.home:8080/",
        "state_dir": "/var/lib/dazfire-notify",
    },
    "collector": {"interval": "5", "journal": "yes"},
    "retention": {"flows_days": "7", "dns_days": "7", "alerts_days": "30", "fw_days": "30"},
}


class Config:
    def __init__(self, path=DEFAULT_PATH):
        cp = configparser.ConfigParser()
        cp.read_dict(DEFAULTS)
        cp.read(path)
        # 0.12: the AI choice lives in its own file next to the main config
        self.path = path
        # 0.12 wrote ai.conf next to this file; 0.13 keeps it in ai/ (which the enforcer
        # may write, after a PIN). The newer one wins.
        here = os.path.dirname(path) or "."
        cp.read([os.path.join(here, "ai.conf"), os.path.join(here, "ai", "ai.conf")])
        self.ai_conf_path = os.path.join(here, "ai", "ai.conf")
        self.ai_store_dir = os.path.join(here, "ai")
        self.cp = cp
        self.db = cp["paths"]["db"]
        self.inventory_db = self.db   # the real device list, even when a test swaps self.db
        self.kea_leases = cp["paths"]["kea_leases"]
        self.zeek_logs = cp["paths"]["zeek_logs"]
        self.suricata_eve = cp["paths"]["suricata_eve"]
        self.lan_net = ipaddress.ip_network(cp["network"]["lan_net"])
        self.iot_net = ipaddress.ip_network(cp["network"]["iot_net"])
        self.iso_net = ipaddress.ip_network(cp["network"]["iso_net"])
        self.guest_net = ipaddress.ip_network(cp["network"]["guest_net"])
        self.router_ips = {s.strip() for s in cp["network"]["router_ips"].split(",") if s.strip()}
        # Dazfire's own interface MACs. A packet the router forwards leaves with the
        # ROUTER's MAC as source, so these must never be treated as device MACs.
        self.router_macs = {s.strip().lower() for s in cp["network"]["router_macs"].split(",") if s.strip()}
        self.mode = cp["network"]["mode"].strip().lower()
        if self.mode not in ("simple", "advanced"):
            raise ValueError("[network] mode must be 'simple' or 'advanced'")
        self.search_domains = tuple(
            "." + s.strip().strip(".").lower() for s in cp["network"]["search_domains"].split(",") if s.strip())
        w = cp["web"]
        self.web_tls = w["tls"].strip().lower()
        self.web_tls_cert, self.web_tls_key, self.web_tls_ca = w["tls_cert"], w["tls_key"], w["tls_ca"]
        self.allowed_hosts = {s.strip().lower() for s in cp["web"]["allowed_hosts"].split(",") if s.strip()}
        self.web_password_file = cp["web"]["password_file"]
        a = cp["ai"]
        self.ai_provider = a["provider"].strip().lower()
        if self.ai_provider not in ("anthropic", "openai", "ollama", "offline"):
            raise ValueError("[ai] provider must be anthropic, openai, ollama or offline")
        self.ai_preset = a["preset"].strip().lower()
        self.ai_endpoint_mac = a["endpoint_mac"].strip().lower()
        self.ai_token_param = a["token_param"].strip() or "max_tokens"
        self.ai_num_ctx = int(a["num_ctx"])
        self.ai_redteam_required = a["redteam_required"].strip().lower() in ("yes", "true", "1", "on")
        self.ai_redteam_status_file = a["redteam_status_file"]
        self.ai_model = a["model"].strip()
        self.ai_url = a["api_url"].strip()
        self.ai_max_tokens = int(a["max_tokens"])
        self.ai_timeout = float(a["timeout"])
        self.ai_max_calls_per_hour = int(a["max_calls_per_hour"])
        self.ai_daily_budget = float(a["daily_budget_usd"])
        self.ai_price_in = float(a["price_in_per_mtok"])
        self.ai_price_out = float(a["price_out_per_mtok"])
        self.ai_socket = a["socket"]
        self.ai_state_db = a["state_db"]
        e = cp["enforcer"]
        self.enf_socket = e["socket"]
        self.enf_state_db = e["state_db"]
        self.enf_pin_file = e["pin_file"]
        self.enf_unbound_file = e["unbound_rules_file"]
        self.enf_groups_file = e["groups_file"]
        self.enf_names_file = e["names_file"]
        self.enf_threshold_file = e["threshold_file"]
        self.enf_interval = float(e["reconcile_interval"])
        self.enf_max_active = int(e["max_active"])
        self.enf_max_pending = int(e["max_pending"])
        self.enf_pending_ttl = int(e["pending_ttl_minutes"]) * 60
        self.enf_protected = {s.strip().lower().strip(".") for s in e["protected_domains"].split(",") if s.strip()}
        d = cp["doh"]
        self.doh_lan_policy = d["lan_policy"].strip().lower()
        if self.doh_lan_policy not in ("log", "block"):
            raise ValueError("[doh] lan_policy must be 'log' or 'block'")
        self.doh_ip_sources = [u.strip() for u in d["ip_sources"].split(",") if u.strip()]
        self.doh_domain_sources = [u.strip() for u in d["domain_sources"].split(",") if u.strip()]
        self.doh_block_relay = cp.getboolean("doh", "block_icloud_private_relay")
        self.doh_max_ips = int(d["max_ips"])
        self.doh_max_domains = int(d["max_domains"])
        self.doh_min_keep_ratio = float(d["min_keep_ratio"])
        self.doh_state_dir = d["state_dir"]
        self.doh_unbound_file = d["unbound_file"]
        self.noisy_per_day = cp.getint("alerts", "noisy_per_day")
        self.noisy_per_hour = cp.getint("alerts", "noisy_per_hour")
        nt = cp["notify"]
        self.notify_enabled = cp.getboolean("notify", "enabled")
        self.notify_server = nt["server"].strip()
        if not self.notify_server.startswith("https://"):
            raise ValueError("[notify] server must be an https:// URL")
        self.notify_topic_file, self.notify_token_file = nt["topic_file"], nt["token_file"]
        self.notify_detail = nt["detail"].strip().lower()
        if self.notify_detail not in ("normal", "minimal"):
            raise ValueError("[notify] detail must be normal or minimal")
        self.notify_quiet_hours = nt["quiet_hours"].strip()
        self.notify_events = {e.strip() for e in nt["events"].split(",") if e.strip()}
        self.notify_ids_min_severity = cp.getint("notify", "ids_min_severity")
        self.notify_max_per_hour = max(1, cp.getint("notify", "max_per_hour"))
        self.notify_interval = max(15, cp.getint("notify", "interval"))
        self.notify_click_url = nt["click_url"].strip()
        self.notify_state_dir = nt["state_dir"]
        self.web_bind = cp["web"]["bind"]
        self.web_port = cp.getint("web", "port")
        self.interval = cp.getfloat("collector", "interval")
        self.journal = cp.getboolean("collector", "journal")
        self.retention = {k: cp.getint("retention", k) for k in cp["retention"]}

    def segment(self, ip):
        """Return 'lan', 'iot', 'iso', 'guest' or None for an IP string. Guest devices
        are listed from their DHCP lease only; their traffic isn't captured."""
        try:
            addr = ipaddress.ip_address(ip)
        except (ValueError, TypeError):
            return None
        if addr in self.lan_net:
            return "lan"
        if addr in self.iot_net:
            return "iot"
        if addr in self.iso_net:
            return "iso"
        if addr in self.guest_net:
            return "guest"
        return None
