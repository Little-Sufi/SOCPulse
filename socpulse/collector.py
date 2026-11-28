"""Live host telemetry collector for Linux (journalctl, auth.log, ss, ps) and custom log tails."""
from datetime import datetime, timezone
from pathlib import Path
import platform
import shutil
import socket
import subprocess
from typing import Any, Dict, Optional


def collect_linux_telemetry(
    journal_lines: int = 300,
    since: Optional[str] = None,
    tail_file: Optional[Path] = None,
) -> Dict[str, Any]:
    """Collect fresh local host logs, listening/established sockets, and running processes."""
    data: Dict[str, Any] = {
        "journal": "",
        "auth": "",
        "custom_tail": "",
        "sockets": "",
        "processes": "",
        "meta": {
            "collected_at": datetime.now(timezone.utc).astimezone().strftime("%Y-%m-%d %H:%M:%S %Z"),
            "hostname": socket.gethostname(),
            "platform": platform.platform(),
            "sources": {},
        },
    }

    if shutil.which("journalctl"):
        cmd = ["journalctl", "-n", str(journal_lines), "--no-pager", "-o", "short"]
        if since:
            cmd.extend(["--since", since])
        try:
            res = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
            if res.returncode == 0:
                data["journal"] = res.stdout
                data["meta"]["sources"]["journalctl"] = f"ok ({len(res.stdout.splitlines())} lines)"
            else:
                data["meta"]["sources"]["journalctl"] = f"error (rc={res.returncode})"
        except Exception as exc:
            data["meta"]["sources"]["journalctl"] = f"error ({exc})"
    else:
        data["meta"]["sources"]["journalctl"] = "unavailable"

    auth_file = Path("/var/log/auth.log")
    if auth_file.exists():
        try:
            lines = auth_file.read_text(encoding="utf-8", errors="replace").splitlines()
            sliced = lines[-journal_lines:]
            data["auth"] = "\n".join(sliced)
            data["meta"]["sources"]["auth_log"] = f"ok ({len(sliced)} lines)"
        except PermissionError:
            data["meta"]["sources"]["auth_log"] = "permission_denied (run with sudo for /var/log/auth.log)"
    else:
        data["meta"]["sources"]["auth_log"] = "not_present (systemd-journald only)"

    if tail_file and tail_file.exists():
        try:
            lines = tail_file.read_text(encoding="utf-8", errors="replace").splitlines()
            sliced = lines[-journal_lines:]
            data["custom_tail"] = "\n".join(sliced)
            data["meta"]["sources"]["custom_tail"] = f"ok ({tail_file}: {len(sliced)} lines)"
        except Exception as exc:
            data["meta"]["sources"]["custom_tail"] = f"error ({exc})"

    if shutil.which("ss"):
        try:
            res = subprocess.run(["ss", "-tunap"], capture_output=True, text=True, timeout=10)
            if res.returncode == 0:
                data["sockets"] = res.stdout
                data["meta"]["sources"]["ss_sockets"] = f"ok ({max(0, len(res.stdout.splitlines()) - 1)} rows)"
        except Exception as exc:
            data["meta"]["sources"]["ss_sockets"] = f"error ({exc})"
    else:
        data["meta"]["sources"]["ss_sockets"] = "unavailable"

    if shutil.which("ps"):
        try:
            res = subprocess.run(["ps", "-eo", "pid,user,comm,args"], capture_output=True, text=True, timeout=10)
            if res.returncode == 0:
                data["processes"] = res.stdout
                data["meta"]["sources"]["ps_processes"] = f"ok ({max(0, len(res.stdout.splitlines()) - 1)} rows)"
        except Exception as exc:
            data["meta"]["sources"]["ps_processes"] = f"error ({exc})"
    else:
        data["meta"]["sources"]["ps_processes"] = "unavailable"

    return data


def collect_live_host_telemetry(
    limit: int = 300,
    since: Optional[str] = None,
    tail_file: Optional[Path] = None,
) -> Dict[str, Any]:
    if platform.system() == "Linux":
        return collect_linux_telemetry(journal_lines=limit, since=since, tail_file=tail_file)
    return {
        "journal": "",
        "auth": "",
        "custom_tail": "",
        "sockets": "",
        "processes": "",
        "meta": {
            "collected_at": datetime.now(timezone.utc).astimezone().strftime("%Y-%m-%d %H:%M:%S %Z"),
            "hostname": socket.gethostname(),
            "platform": platform.platform(),
            "sources": {"host": "non-linux live collection not active; use file upload/sample mode"},
        },
    }
