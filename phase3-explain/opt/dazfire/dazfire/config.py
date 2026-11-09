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
        "router_ips": "10.10.10.1,10.10.30.1",
        "router_macs": "",
        # DHCP search domains: "x.com.lan.dazfire.home" is a resolver retry, not a real lookup
        "search_domains": "lan.dazfire.home,iot.dazfire.home",
    },
    "web": {"bind": "10.10.10.1", "port": "8080",
            # Host headers accepted (DNS-rebinding protection); any port
            "allowed_hosts": "10.10.10.1,fw.dazfire.home,localhost,127.0.0.1"},
    "ai": {
        "provider": "anthropic",          # anthropic | offline
        "model": "claude-haiku-5-5",
        "api_url": "https://api.anthropic.com/v1/messages",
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
    "collector": {"interval": "5", "journal": "yes"},
    "retention": {"flows_days": "7", "dns_days": "7", "alerts_days": "30", "fw_days": "30"},
}


class Config:
    def __init__(self, path=DEFAULT_PATH):
        cp = configparser.ConfigParser()
        cp.read_dict(DEFAULTS)
        cp.read(path)
        self.cp = cp
        self.db = cp["paths"]["db"]
        self.kea_leases = cp["paths"]["kea_leases"]
        self.zeek_logs = cp["paths"]["zeek_logs"]
        self.suricata_eve = cp["paths"]["suricata_eve"]
        self.lan_net = ipaddress.ip_network(cp["network"]["lan_net"])
        self.iot_net = ipaddress.ip_network(cp["network"]["iot_net"])
        self.router_ips = {s.strip() for s in cp["network"]["router_ips"].split(",") if s.strip()}
        # Dazfire's own interface MACs. A packet the router forwards leaves with the
        # ROUTER's MAC as source, so these must never be treated as device MACs.
        self.router_macs = {s.strip().lower() for s in cp["network"]["router_macs"].split(",") if s.strip()}
        self.search_domains = tuple(
            "." + s.strip().strip(".").lower() for s in cp["network"]["search_domains"].split(",") if s.strip())
        self.allowed_hosts = {s.strip().lower() for s in cp["web"]["allowed_hosts"].split(",") if s.strip()}
        a = cp["ai"]
        self.ai_provider = a["provider"].strip().lower()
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
        self.web_bind = cp["web"]["bind"]
        self.web_port = cp.getint("web", "port")
        self.interval = cp.getfloat("collector", "interval")
        self.journal = cp.getboolean("collector", "journal")
        self.retention = {k: cp.getint("retention", k) for k in cp["retention"]}

    def segment(self, ip):
        """Return 'lan', 'iot' or None for an IP string."""
        try:
            addr = ipaddress.ip_address(ip)
        except (ValueError, TypeError):
            return None
        if addr in self.lan_net:
            return "lan"
        if addr in self.iot_net:
            return "iot"
        return None
