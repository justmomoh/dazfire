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
    },
    "web": {"bind": "10.10.10.1", "port": "8080"},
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
