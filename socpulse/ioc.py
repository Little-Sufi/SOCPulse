"""Automated Indicator of Compromise (IOC) extraction from logs and alerts."""
import ipaddress
import re
from typing import Dict, List, Any

IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
URL_RE = re.compile(r"https?://[^\s\x22\x27<>]+")
HASH_RE = re.compile(r"\b(?:[a-fA-F0-9]{32}|[a-fA-F0-9]{64})\b")

_INTERNAL_NETS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
)


def _is_internal_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip_obj, ipaddress.IPv4Address):
        return any(ip_obj in net for net in _INTERNAL_NETS)
    return ip_obj.is_private or ip_obj.is_loopback


def extract_iocs(events: List[Dict[str, Any]]) -> Dict[str, List[str]]:
    external_ips = set()
    internal_ips = set()
    urls = set()
    hashes = set()
    users = set()

    for ev in events:
        blob = " ".join(str(v) for v in ev.values() if v)
        for ip_str in IP_RE.findall(blob):
            try:
                ip_obj = ipaddress.ip_address(ip_str)
                if _is_internal_ip(ip_obj):
                    internal_ips.add(ip_str)
                else:
                    external_ips.add(ip_str)
            except ValueError:
                pass
        for u in URL_RE.findall(blob):
            urls.add(u)
        for h in HASH_RE.findall(blob):
            hashes.add(h.lower())
        user = ev.get("user")
        if user and user not in ("-", "unknown", "local"):
            users.add(user)

    return {
        "external_ips": sorted(external_ips),
        "internal_ips": sorted(internal_ips),
        "urls": sorted(urls),
        "hashes": sorted(hashes),
        "users": sorted(users),
    }
