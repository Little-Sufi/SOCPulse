"""Multi-source log normalization and Splunk CIM formatting for SOCPulse."""
import json
import re
import urllib.parse
from typing import Dict, List, Any

AUTH_SSH_RE = re.compile(
    r"^(?P<ts>\w+\s+\d+\s+\d+:\d+:\d+)\s+(?P<host>\S+)\s+sshd\[\d+\]:\s+"
    r"(?P<action>Failed|Accepted)\s+(?:password|publickey)\s+for\s+(?:invalid user\s+)?"
    r"(?P<user>\S+)\s+from\s+(?P<src_ip>\S+)"
)
SUDO_RE = re.compile(
    r"^(?P<ts>\w+\s+\d+\s+\d+:\d+:\d+)\s+(?P<host>\S+)\s+sudo:\s+(?P<user>\S+)\s*:.*COMMAND=(?P<cmd>.+)$"
)
JOURNAL_GENERIC_RE = re.compile(
    r"^(?P<ts>\w+\s+\d+\s+\d+:\d+:\d+)\s+(?P<host>\S+)\s+(?P<proc>[^:\[]+)(?:\[\d+\])?:\s*(?P<msg>.+)$"
)
WEB_RE = re.compile(
    r'^(?P<src_ip>\S+)\s+\S+\s+\S+\s+\[(?P<ts>[^\]]+)\]\s+'
    r'"(?P<method>\S+)\s+(?P<uri>.+?)\s+HTTP/[\d.]+"\s+(?P<status>\d{3})\s+\d+\s+"[^"]*"\s+"(?P<ua>[^"]*)"'
)


def _split_host_port(addr: str) -> tuple[str, int]:
    addr = addr.strip()
    if addr in ("*", "*:*", "0.0.0.0:*", "[::]:*"):
        return addr, 0
    if addr.startswith("["):
        m = re.match(r"^\[([^\]]+)\]:(\d+|\*)$", addr)
        if m:
            ip = m.group(1).split("%")[0]
            port = int(m.group(2)) if m.group(2).isdigit() else 0
            return ip, port
    if ":" in addr:
        host, port_s = addr.rsplit(":", 1)
        host = host.split("%")[0]
        return host, int(port_s) if port_s.isdigit() else 0
    return addr, 0


def parse_linux_logs(text: str, source_type: str = "linux_journal") -> List[Dict[str, Any]]:
    events: List[Dict[str, Any]] = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("-- "):
            continue
        m = AUTH_SSH_RE.match(line)
        if m:
            action = "failure" if m.group("action") == "Failed" else "success"
            events.append({
                "source_type": source_type,
                "timestamp": m.group("ts"),
                "host": m.group("host"),
                "user": m.group("user"),
                "src_ip": m.group("src_ip").split("%")[0],
                "event_type": f"ssh_{action}",
                "command_line": "",
                "message": line,
            })
            continue
        ms = SUDO_RE.match(line)
        if ms:
            events.append({
                "source_type": source_type,
                "timestamp": ms.group("ts"),
                "host": ms.group("host"),
                "user": ms.group("user"),
                "src_ip": "127.0.0.1",
                "event_type": "sudo_exec",
                "command_line": ms.group("cmd").strip(),
                "message": line,
            })
            continue
        mg = JOURNAL_GENERIC_RE.match(line)
        if mg:
            events.append({
                "source_type": source_type,
                "timestamp": mg.group("ts"),
                "host": mg.group("host"),
                "user": "system",
                "src_ip": "",
                "event_type": f"journal_{mg.group('proc').strip().lower()}",
                "command_line": mg.group("msg").strip(),
                "message": line,
            })
    return events


def parse_windows_events(text: str) -> List[Dict[str, Any]]:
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
            4688: "win_process_create",
            4720: "win_user_created",
            4732: "win_group_member_added",
            3: "win_network_connect",
        }.get(eid, f"win_event_{eid}")
        events.append({
            "source_type": "windows_event",
            "timestamp": rec.get("timestamp", ""),
            "host": rec.get("host", "unknown"),
            "user": rec.get("user", "unknown"),
            "src_ip": rec.get("src_ip", ""),
            "dest_ip": rec.get("dest_ip", ""),
            "dest_port": int(rec.get("dest_port") or 0),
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
            raw_uri = m.group("uri")
            events.append({
                "source_type": "web_access",
                "timestamp": m.group("ts"),
                "host": "web-gateway",
                "user": "-",
                "src_ip": m.group("src_ip"),
                "method": m.group("method"),
                "uri": raw_uri,
                "uri_decoded": urllib.parse.unquote_plus(raw_uri),
                "status": int(m.group("status")),
                "user_agent": m.group("ua"),
                "event_type": "http_request",
                "message": f"{raw_uri} UA={m.group('ua')}",
            })
    return events


def parse_ss_sockets(text: str, host: str = "localhost") -> List[Dict[str, Any]]:
    events: List[Dict[str, Any]] = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("Netid "):
            continue
        parts = line.split()
        if len(parts) < 6:
            continue
        netid, state = parts[0], parts[1]
        local_ip, local_port = _split_host_port(parts[4])
        peer_ip, peer_port = _split_host_port(parts[5])
        proc_info = " ".join(parts[6:]) if len(parts) > 6 else ""
        events.append({
            "source_type": "network_socket",
            "timestamp": "",
            "host": host,
            "user": "system",
            "netid": netid,
            "state": state,
            "src_ip": local_ip,
            "local_port": local_port,
            "dest_ip": peer_ip,
            "dest_port": peer_port if state == "ESTAB" else local_port,
            "event_type": f"socket_{state.lower()}",
            "command_line": proc_info,
            "message": line,
        })
    return events


def parse_processes(text: str, host: str = "localhost") -> List[Dict[str, Any]]:
    events: List[Dict[str, Any]] = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("PID "):
            continue
        parts = line.split(None, 3)
        if len(parts) < 4:
            continue
        pid, user, comm, args = parts
        # Ignore our own analyzer or browser helper lines unless genuinely suspicious
        if "socpulse" in args.lower():
            continue
        events.append({
            "source_type": "process_audit",
            "timestamp": "",
            "host": host,
            "user": user,
            "pid": pid,
            "comm": comm,
            "src_ip": "",
            "event_type": "process_running",
            "command_line": args,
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
