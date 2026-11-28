"""Automated Indicator of Compromise (IOC) extraction with IPv4/IPv6 classification."""
import ipaddress
import re
from typing import Dict, List, Any

IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
URL_RE = re.compile(r"https?://[^\s\x22\x27<>]+")

_INTERNAL_V4 = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("0.0.0.0/8"),
)


def _classify_ip(ip_str: str) -> str | None:
    ip_str = ip_str.strip("[]").split("%")[0]
    if not ip_str or ip_str in ("*", "0.0.0.0", "::"):
        return None
    try:
        obj = ipaddress.ip_address(ip_str)
    except ValueError:
        return None
    if isinstance(obj, ipaddress.IPv4Address):
        if any(obj in n for n in _INTERNAL_V4):
            return "internal"
        return "external"
    if obj.is_loopback or obj.is_link_local or obj.is_private or obj.is_unspecified:
        return "internal"
    return "external"


def extract_iocs(events: List[Dict[str, Any]]) -> Dict[str, List[str]]:
    external_ips = set()
    internal_ips = set()
    urls = set()
    users = set()

    for ev in events:
        for field in ("src_ip", "dest_ip"):
            val = str(ev.get(field) or "")
            cls = _classify_ip(val)
            if cls == "external":
                external_ips.add(val.strip("[]").split("%")[0])
            elif cls == "internal":
                internal_ips.add(val.strip("[]").split("%")[0])

        # Also extract IPv4s in raw log messages (excluding socket headers already checked)
        if ev.get("source_type") in ("linux_journal", "linux_auth", "windows_event", "web_access"):
            msg = str(ev.get("message") or "")
            for ip_s in IPV4_RE.findall(msg):
                cls = _classify_ip(ip_s)
                if cls == "external":
                    external_ips.add(ip_s)
                elif cls == "internal":
                    internal_ips.add(ip_s)

        for field in ("command_line", "message"):
            for u in URL_RE.findall(str(ev.get(field) or "")):
                urls.add(u)

        user = ev.get("user")
        if user and user not in ("-", "unknown", "local", "system"):
            users.add(user)

    return {
        "external_ips": sorted(external_ips),
        "internal_ips": sorted(internal_ips),
        "urls": sorted(urls),
        "users": sorted(users),
    }
