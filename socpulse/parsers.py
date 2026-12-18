"""Multi-source log normalization and Splunk CIM formatting for SOCPulse.

Supports Linux auth/syslog/journald, Linux UFW/iptables firewall logs,
Windows Event JSON/JSONL, Apache/Nginx HTTP access logs, ss sockets, and ps processes,
preserving source_file and 1-based line_no provenance for zero-hallucination triage.
"""
from __future__ import annotations

import json
import re
import urllib.parse
from typing import Any, Dict, List

AUTH_SSH_RE = re.compile(
    r"^(?P<ts>(?:\d{4}-\d{2}-\d{2}[T\s]\d{2}:\d{2}:\d{2}\S*|\w+\s+\d+\s+\d+:\d+:\d+))\s+"
    r"(?P<host>\S+)\s+sshd\[\d+\]:\s+"
    r"(?P<action>Failed|Accepted)\s+(?:password|publickey|keyboard-interactive[^\s]*)\s+for\s+"
    r"(?:invalid user\s+)?(?P<user>\S+)\s+from\s+(?P<src_ip>\S+)"
)
SUDO_RE = re.compile(
    r"^(?P<ts>(?:\d{4}-\d{2}-\d{2}[T\s]\d{2}:\d{2}:\d{2}\S*|\w+\s+\d+\s+\d+:\d+:\d+))\s+"
    r"(?P<host>\S+)\s+sudo(?:\[\d+\])?:\s+(?P<user>\S+)\s*:.*COMMAND=(?P<cmd>.+)$"
)
FW_RE = re.compile(
    r"^(?P<ts>(?:\d{4}-\d{2}-\d{2}[T\s]\d{2}:\d{2}:\d{2}\S*|\w+\s+\d+\s+\d+:\d+:\d+))\s+"
    r"(?P<host>\S+)\s+kernel:.*?(?:UFW BLOCK|IPTABLES|NFT).*?"
    r"SRC=(?P<src_ip>\S+)\s+DST=(?P<dest_ip>\S+).*?PROTO=(?P<proto>\S+)(?:.*?DPT=(?P<dport>\d+))?"
)
JOURNAL_GENERIC_RE = re.compile(
    r"^(?P<ts>(?:\d{4}-\d{2}-\d{2}[T\s]\d{2}:\d{2}:\d{2}\S*|\w+\s+\d+\s+\d+:\d+:\d+))\s+"
    r"(?P<host>\S+)\s+(?P<proc>[^:\[\s]+)(?:\[\d+\])?:\s*(?P<msg>.+)$"
)
WEB_RE = re.compile(
    r'^(?P<src_ip>\S+)\s+\S+\s+\S+\s+\[(?P<ts>[^\]]+)\]\s+'
    r'"(?P<method>\S+)\s+(?P<uri>.+?)\s+HTTP/[\d.]+"\s+(?P<status>\d{3})\s+\S+(?:\s+"[^"]*"\s+"(?P<ua>[^"]*)")?'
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


def parse_linux_logs(
    text: str,
    source_type: str = "linux_journal",
    source_file: str = "",
    start_line: int = 1,
) -> List[Dict[str, Any]]:
    events: List[Dict[str, Any]] = []
    for idx, line in enumerate(text.splitlines(), start=start_line):
        raw = line.strip()
        if not raw or raw.startswith("-- "):
            continue
        m = AUTH_SSH_RE.match(raw)
        if m:
            action = "failure" if m.group("action") == "Failed" else "success"
            events.append({
                "source_type": source_type,
                "source_file": source_file or source_type,
                "line_no": idx,
                "timestamp": m.group("ts"),
                "host": m.group("host"),
                "user": m.group("user"),
                "src_ip": m.group("src_ip").split("%")[0],
                "event_type": f"ssh_{action}",
                "command_line": "",
                "message": raw,
            })
            continue
        ms = SUDO_RE.match(raw)
        if ms:
            events.append({
                "source_type": source_type,
                "source_file": source_file or source_type,
                "line_no": idx,
                "timestamp": ms.group("ts"),
                "host": ms.group("host"),
                "user": ms.group("user"),
                "src_ip": "127.0.0.1",
                "event_type": "sudo_exec",
                "command_line": ms.group("cmd").strip(),
                "message": raw,
            })
            continue
        mf = FW_RE.match(raw)
        if mf:
            events.append({
                "source_type": "firewall_log",
                "source_file": source_file or "firewall_log",
                "line_no": idx,
                "timestamp": mf.group("ts"),
                "host": mf.group("host"),
                "user": "-",
                "src_ip": mf.group("src_ip"),
                "dest_ip": mf.group("dest_ip"),
                "dest_port": int(mf.group("dport") or 0),
                "event_type": "firewall_drop",
                "command_line": "",
                "message": raw,
            })
            continue
        mg = JOURNAL_GENERIC_RE.match(raw)
        if mg:
            msg_text = mg.group("msg").strip()
            events.append({
                "source_type": source_type,
                "source_file": source_file or source_type,
                "line_no": idx,
                "timestamp": mg.group("ts"),
                "host": mg.group("host"),
                "user": "system",
                "src_ip": "",
                "event_type": f"journal_{mg.group('proc').strip().lower()}",
                "command_line": msg_text,
                "message": raw,
            })
            continue
        # Fallback: retain unmatched plain text log line so custom uploads are never silently lost
        events.append({
            "source_type": source_type,
            "source_file": source_file or source_type,
            "line_no": idx,
            "timestamp": "",
            "host": "uploaded-host",
            "user": "-",
            "src_ip": "",
            "event_type": "raw_log_line",
            "command_line": raw,
            "message": raw,
        })
    return events


def parse_windows_events(text: str, source_file: str = "windows_event", start_line: int = 1) -> List[Dict[str, Any]]:
    events: List[Dict[str, Any]] = []
    stripped = text.strip()
    if stripped.startswith("["):
        try:
            arr = json.loads(stripped)
            if isinstance(arr, list):
                for idx, rec in enumerate(arr, start=start_line):
                    if isinstance(rec, dict):
                        events.append(_win_record_to_event(rec, source_file, idx))
                return events
        except Exception:
            pass

    for idx, line in enumerate(text.splitlines(), start=start_line):
        s = line.strip()
        if not s:
            continue
        try:
            rec = json.loads(s)
        except json.JSONDecodeError:
            continue
        if isinstance(rec, dict):
            events.append(_win_record_to_event(rec, source_file, idx))
    return events


def _win_record_to_event(rec: Dict[str, Any], source_file: str, line_no: int) -> Dict[str, Any]:
    try:
        eid = int(rec.get("event_id", rec.get("EventID", 0)) or 0)
    except (TypeError, ValueError):
        eid = 0
    try:
        dport = int(rec.get("dest_port") or 0)
    except (TypeError, ValueError):
        dport = 0
    etype = {
        4625: "win_logon_failure",
        4624: "win_logon_success",
        4648: "win_explicit_creds",
        4672: "win_special_priv_logon",
        4688: "win_process_create",
        4698: "win_scheduled_task_created",
        4720: "win_user_created",
        4728: "win_group_member_added",
        4732: "win_group_member_added",
        7045: "win_service_installed",
        1102: "win_audit_log_cleared",
        3: "win_network_connect",
    }.get(eid, f"win_event_{eid}")
    return {
        "source_type": "windows_event",
        "source_file": source_file,
        "line_no": line_no,
        "timestamp": rec.get("timestamp", rec.get("TimeCreated", "")),
        "host": rec.get("host", rec.get("Computer", "unknown")),
        "user": rec.get("user", rec.get("TargetUserName", "unknown")),
        "src_ip": rec.get("src_ip", rec.get("IpAddress", "")),
        "dest_ip": rec.get("dest_ip", ""),
        "dest_port": dport,
        "event_id": eid,
        "event_type": etype,
        "image": rec.get("image", rec.get("NewProcessName", "")),
        "command_line": rec.get("command_line", rec.get("CommandLine", "")),
        "message": rec.get("message") or rec.get("command_line") or json.dumps(rec),
    }


def parse_web_access(text: str, source_file: str = "web_access", start_line: int = 1) -> List[Dict[str, Any]]:
    events: List[Dict[str, Any]] = []
    for idx, line in enumerate(text.splitlines(), start=start_line):
        raw = line.strip()
        if not raw:
            continue
        m = WEB_RE.match(raw)
        if m:
            raw_uri = m.group("uri")
            ua = m.group("ua") or ""
            events.append({
                "source_type": "web_access",
                "source_file": source_file,
                "line_no": idx,
                "timestamp": m.group("ts"),
                "host": "web-gateway",
                "user": "-",
                "src_ip": m.group("src_ip"),
                "method": m.group("method"),
                "uri": raw_uri,
                "uri_decoded": urllib.parse.unquote_plus(raw_uri),
                "status": int(m.group("status")),
                "user_agent": ua,
                "event_type": "http_request",
                "message": f"{raw_uri} UA={ua}",
            })
    return events


def parse_ss_sockets(text: str, host: str = "localhost") -> List[Dict[str, Any]]:
    events: List[Dict[str, Any]] = []
    for idx, line in enumerate(text.splitlines(), start=1):
        raw = line.strip()
        if not raw or raw.startswith("Netid "):
            continue
        parts = raw.split()
        if len(parts) < 6:
            continue
        netid, state = parts[0], parts[1]
        local_ip, local_port = _split_host_port(parts[4])
        peer_ip, peer_port = _split_host_port(parts[5])
        proc_info = " ".join(parts[6:]) if len(parts) > 6 else ""
        events.append({
            "source_type": "network_socket",
            "source_file": "ss -tunap",
            "line_no": idx,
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
            "message": raw,
        })
    return events


def parse_processes(text: str, host: str = "localhost") -> List[Dict[str, Any]]:
    events: List[Dict[str, Any]] = []
    for idx, line in enumerate(text.splitlines(), start=1):
        raw = line.strip()
        if not raw or raw.startswith("PID "):
            continue
        parts = raw.split(None, 3)
        if len(parts) < 4:
            continue
        pid, user, comm, args = parts
        if "socpulse" in args.lower():
            continue
        events.append({
            "source_type": "process_audit",
            "source_file": "ps -eo",
            "line_no": idx,
            "timestamp": "",
            "host": host,
            "user": user,
            "pid": pid,
            "comm": comm,
            "src_ip": "",
            "event_type": "process_running",
            "command_line": args,
            "message": raw,
        })
    return events


def parse_auto_log_text(raw_text: str, source_name: str = "uploaded_log", start_line: int = 1) -> List[Dict[str, Any]]:
    """Accurately route mixed/uploaded log text line-by-line while preserving exact file & line numbers."""
    events: List[Dict[str, Any]] = []
    stripped = raw_text.strip()
    if stripped.startswith("[") and stripped.endswith("]"):
        try:
            return parse_windows_events(stripped, source_file=source_name, start_line=start_line)
        except Exception:
            pass

    for idx, line in enumerate(raw_text.splitlines(), start=start_line):
        s = line.strip()
        if not s:
            continue
        if s.startswith("{") and s.endswith("}"):
            try:
                events.extend(parse_windows_events(s, source_file=source_name, start_line=idx))
                continue
            except Exception:
                pass
        if WEB_RE.match(s):
            events.extend(parse_web_access(s, source_file=source_name, start_line=idx))
            continue
        st = "linux_auth" if ("sshd[" in s or "sudo:" in s or "auth" in source_name.lower()) else "linux_journal"
        events.extend(parse_linux_logs(s, source_type=st, source_file=source_name, start_line=idx))
    return events


def to_splunk_cim(events: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Map normalized SOCPulse events into Splunk CIM-compatible JSON payloads."""
    cim: List[Dict[str, Any]] = []
    for ev in events:
        cim.append({
            "time": ev.get("timestamp", ""),
            "sourcetype": f"socpulse:{ev.get('source_type', 'generic')}",
            "source": ev.get("source_file", ""),
            "host": ev.get("host", "unknown"),
            "event": {
                "action": ev.get("event_type"),
                "src": ev.get("src_ip"),
                "dest": ev.get("dest_ip") or ev.get("host"),
                "dest_port": ev.get("dest_port") or None,
                "user": ev.get("user"),
                "process": ev.get("command_line") or ev.get("image") or None,
                "url": ev.get("uri") or None,
                "line_no": ev.get("line_no"),
                "raw": ev.get("message"),
            },
        })
    return cim
