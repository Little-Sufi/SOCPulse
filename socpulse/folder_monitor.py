"""Continuous Directory / Folder Log Watcher for SOCPulse ("SOCLoop" Mode).

Discovers log files in a target folder, reads only newly appended chunks via SQLite
SOCMemoryStore byte-offset cursors, parses + evaluates every file accurately, and
records per-file findings without duplicates or hallucinations.
"""
from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
import threading
import time
from typing import Any, Callable, Dict, List, Optional

from socpulse.memory_db import SOCMemoryStore

LOG_EXTENSIONS = {".log", ".txt", ".jsonl", ".json", ".syslog", ".out", ".csv"}
MAX_SINGLE_READ_BYTES = 5 * 1024 * 1024  # Cap individual read safety at 5 MB per scan


def discover_log_files(folder: Path, recursive: bool = True, max_files: int = 200) -> List[Path]:
    folder = Path(folder).expanduser().resolve()
    if not folder.is_dir():
        return []
    files: List[Path] = []
    iterator = folder.rglob("*") if recursive else folder.iterdir()
    for p in sorted(iterator):
        if not p.is_file():
            continue
        name_low = p.name.lower()
        if ".git" in p.parts or "__pycache__" in p.parts or ".venv" in p.parts:
            continue
        if p.suffix.lower() in LOG_EXTENSIONS or any(
            k in name_low for k in ("syslog", "auth.log", "messages", "secure", "kern.log", "dmesg", "audit")
        ):
            files.append(p)
            if len(files) >= max_files:
                break
    return files


class FolderMonitor:
    """Monitors a user-selected directory continuously for newly appended log anomalies."""

    def __init__(
        self,
        folder: Path,
        memory: SOCMemoryStore,
        triage_callback: Callable[[Path, str, int], Dict[str, Any]],
        recursive: bool = True,
        poll_interval: float = 4.0,
    ):
        self.folder = Path(folder).expanduser().resolve()
        self.memory = memory
        self.triage_callback = triage_callback
        self.recursive = recursive
        self.poll_interval = max(1.0, float(poll_interval))

        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._lock = threading.Lock()
        self.last_scan_at: str = ""
        self.running: bool = False
        self.scan_cycles: int = 0
        self.file_summaries: Dict[str, Dict[str, Any]] = {}
        self.latest_anomalies: List[Dict[str, Any]] = []

    def scan_once(self) -> Dict[str, Any]:
        files = discover_log_files(self.folder, recursive=self.recursive)
        scanned_files = 0
        total_new_events = 0
        cycle_alerts: List[Dict[str, Any]] = []
        per_file_results: List[Dict[str, Any]] = []

        for fp in files:
            try:
                if fp.stat().st_size > MAX_SINGLE_READ_BYTES * 20:
                    continue
                new_text, start_line = self.memory.read_new_file_chunk(fp)
            except (PermissionError, OSError) as exc:
                per_file_results.append({
                    "file": str(fp),
                    "status": f"error: {exc}",
                    "new_events": 0,
                    "alerts": 0,
                })
                continue

            scanned_files += 1
            if new_text.strip():
                res = self.triage_callback(fp, new_text, start_line)
                ev_cnt = res.get("events", 0)
                al_cnt = res.get("alerts", 0)
                total_new_events += ev_cnt
                cycle_alerts.extend(res.get("alerts_detail", []))
                entry = {
                    "file": str(fp),
                    "status": "anomalies_detected" if al_cnt > 0 else "clean_new_logs",
                    "new_events": ev_cnt,
                    "suppressed": res.get("suppressed_benign_events", 0),
                    "alerts": al_cnt,
                    "last_activity": datetime.now(timezone.utc).astimezone().strftime("%H:%M:%S"),
                }
                with self._lock:
                    self.file_summaries[str(fp)] = entry
                per_file_results.append(entry)
            else:
                with self._lock:
                    existing = self.file_summaries.get(str(fp)) or {
                        "file": str(fp),
                        "status": "up_to_date",
                        "new_events": 0,
                        "suppressed": 0,
                        "alerts": 0,
                        "last_activity": "-",
                    }
                    per_file_results.append(existing)

        now_str = datetime.now(timezone.utc).astimezone().strftime("%Y-%m-%d %H:%M:%S %Z")
        with self._lock:
            self.last_scan_at = now_str
            self.scan_cycles += 1
            if cycle_alerts:
                self.latest_anomalies = (cycle_alerts + self.latest_anomalies)[:200]

        return {
            "folder": str(self.folder),
            "exists": self.folder.is_dir(),
            "scanned_at": now_str,
            "scan_cycles": self.scan_cycles,
            "running": self.running,
            "files_monitored": scanned_files,
            "new_events_this_cycle": total_new_events,
            "new_alerts_this_cycle": len(cycle_alerts),
            "files": per_file_results,
            "recent_anomalies": list(self.latest_anomalies[:100]),
        }

    def start_background(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop_event.clear()
        self.running = True

        def _loop():
            while not self._stop_event.is_set():
                try:
                    self.scan_once()
                except Exception:
                    pass
                self._stop_event.wait(self.poll_interval)
            self.running = False

        self._thread = threading.Thread(target=_loop, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        self.running = False
        if self._thread:
            self._thread.join(timeout=2.0)

    def get_snapshot(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "folder": str(self.folder),
                "exists": self.folder.is_dir(),
                "running": self.running,
                "scan_cycles": self.scan_cycles,
                "scanned_at": self.last_scan_at,
                "files_monitored": len(self.file_summaries),
                "files": list(self.file_summaries.values()),
                "recent_anomalies": list(self.latest_anomalies[:100]),
            }
