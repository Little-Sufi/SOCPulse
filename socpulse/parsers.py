"""Log ingestion and Splunk CIM normalization for Linux auth, Windows Sysmon, and Web logs."""
import json
import re
from typing import Dict, List, Any

AUTH_FAILED_RE = re.compile(
    r"^(?P<ts>\w+\s+\d+\s+\d+:\d+:\d+)\s+(?P<host>\S+)\s+sshd\[\d+\]:\s+"
    r"(?P<action>Failed|Accepted)\s+(?:password|publickey)\s+for\s+(?:invalid user\s+)?"
    r"(?P<user>\S+)\s+from\s+(?P<src_ip>\d+\.\d+\.\d+\.\d+)"
)
SUDO_RE = re.compile(
    r"^(?P<ts>\w+\s+\d+\s+\d+:\d+:\d+)\s+(?P<host>\S+)\s+sudo:\s+(?P<user>\S+)\s*:.*COMMAND=(?P<cmd>.+)$"
)
WEB_RE = re.compile(
    r'^(?P<src_ip>\d+\.\d+\.\d+\.\d+)\s+\S+\s+\S+\s+\[(?P<ts>[^\]]+)\]\s+'
    r'"(?P<method>\S+)\s+(?P<uri>\S+)\s+[^"]+"\s+(?P<status>\d{3})\s+\d+\s+"[^"]*"\s+"(?P<ua>[^"]*)"'
)


def parse_linux_auth(text: str) -> List[Dict[str, Any]]:
    events: List[Dict[str, Any]] = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        m = AUTH_FAILED_RE.match(line)
        if m:
            action = "failure" if m.group("action") == "Failed" else "success"
            events.append({
                "source_type": "linux_auth",
                "timestamp": m.group("ts"),
                "host": m.group("host"),
                "user": m.group("user"),
                "src_ip": m.group("src_ip"),
                "event_type": f"ssh_{action}",
                "message": line,
            })
            continue
        ms = SUDO_RE.match(line)
        if ms:
            events.append({
                "source_type": "linux_auth",
                "timestamp": ms.group("ts"),
                "host": ms.group("host"),
                "user": ms.group("user"),
                "src_ip": "local",
                "event_type": "sudo_exec",
                "command_line": ms.group("cmd").strip(),
                "message": line,
            })
    return events


def parse_windows_sysmon(text: str) -> List[Dict[str, Any]]:
    events: List[Dict[str, Any]] = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        rec = json.loads(line)
        eid = int(rec.get("event_id", 0))
        etype = {
            4625: "win_logon_failure",
            4624: "win_logon_success",
            1: "sysmon_process_create",
            3: "sysmon_network_connect",
            11: "sysmon_file_create",
        }.get(eid, f"win_event_{eid}")
        events.append({
            "source_type": "windows_sysmon",
            "timestamp": rec.get("timestamp", ""),
            "host": rec.get("host", "unknown"),
            "user": rec.get("user", "unknown"),
            "src_ip": rec.get("src_ip", ""),
            "dest_ip": rec.get("dest_ip", ""),
            "dest_port": rec.get("dest_port", 0),
            "event_id": eid,
            "event_type": etype,
            "image": rec.get("image", ""),
            "command_line": rec.get("command_line", ""),
            "message": rec.get("message") or rec.get("command_line") or json.dumps(rec),
        })
    return events


def parse_web_access(text: str) -> List[Dict[str, Any]]:
    events: List[Dict[str, Any]] = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        m = WEB_RE.match(line)
        if m:
            events.append({
                "source_type": "web_access",
                "timestamp": m.group("ts"),
                "host": "web-gateway",
                "user": "-",
                "src_ip": m.group("src_ip"),
                "method": m.group("method"),
                "uri": m.group("uri"),
                "status": int(m.group("status")),
                "user_agent": m.group("ua"),
                "event_type": "http_request",
                "message": line,
            })
    return events


def to_splunk_cim(events: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Map normalized SOCPulse events into Splunk CIM-compatible JSON payloads."""
    cim: List[Dict[str, Any]] = []
    for ev in events:
        cim.append({
            "time": ev.get("timestamp", ""),
            "sourcetype": f"socpulse:{ev.get('source_type', 'generic')}",
            "host": ev.get("host", "unknown"),
            "event": {
                "action": ev.get("event_type"),
                "src": ev.get("src_ip"),
                "dest": ev.get("dest_ip") or ev.get("host"),
                "dest_port": ev.get("dest_port") or None,
                "user": ev.get("user"),
                "process": ev.get("command_line") or ev.get("image") or None,
                "url": ev.get("uri") or None,
                "raw": ev.get("message"),
            },
        })
    return cim
