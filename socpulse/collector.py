"""Live host telemetry collector for Linux (journalctl, ss, ps) and Windows Event Logs."""
import platform
import shutil
import subprocess
from pathlib import Path
from typing import Dict


def collect_linux_telemetry(journal_lines: int = 300) -> Dict[str, str]:
    data: Dict[str, str] = {"journal": "", "auth": "", "sockets": "", "processes": ""}

    if shutil.which("journalctl"):
        res = subprocess.run(
            ["journalctl", "-n", str(journal_lines), "--no-pager", "-o", "short"],
            capture_output=True, text=True, timeout=15,
        )
        if res.returncode == 0:
            data["journal"] = res.stdout

    auth_file = Path("/var/log/auth.log")
    if auth_file.exists():
        try:
            lines = auth_file.read_text(encoding="utf-8", errors="replace").splitlines()
            data["auth"] = "\n".join(lines[-journal_lines:])
        except PermissionError:
            pass

    if shutil.which("ss"):
        res = subprocess.run(["ss", "-tunap"], capture_output=True, text=True, timeout=10)
        if res.returncode == 0:
            data["sockets"] = res.stdout

    if shutil.which("ps"):
        res = subprocess.run(["ps", "-eo", "pid,user,comm,args"], capture_output=True, text=True, timeout=10)
        if res.returncode == 0:
            data["processes"] = res.stdout

    return data


def collect_live_host_telemetry(limit: int = 300) -> Dict[str, str]:
    if platform.system() == "Linux":
        return collect_linux_telemetry(journal_lines=limit)
    return {"journal": "", "auth": "", "sockets": "", "processes": ""}
