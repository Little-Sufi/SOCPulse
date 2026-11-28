"""Persistent SQLite Memory Engine for SOCPulse.

Maintains:
- Incremental file byte-offset & inode cursors (for accurate folder monitoring without duplicates)
- Historical actor/IP reputation across log sessions
- Host baseline observations (normal users, processes, listening ports)
- Deduplicated alert history & scan audit log
"""
from __future__ import annotations

import hashlib
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


def _now_iso() -> str:
    return datetime.now(timezone.utc).astimezone().strftime("%Y-%m-%d %H:%M:%S %Z")


class SOCMemoryStore:
    """Thread-safe SQLite store giving SOCPulse persistent log memory across scans."""

    def __init__(self, db_path: Path):
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=10.0)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_schema(self) -> None:
        with self._lock, self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS file_cursors (
                    file_path TEXT PRIMARY KEY,
                    inode INTEGER DEFAULT 0,
                    file_size INTEGER DEFAULT 0,
                    byte_offset INTEGER DEFAULT 0,
                    head_hash TEXT DEFAULT '',
                    last_scanned TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS actor_memory (
                    src_ip TEXT PRIMARY KEY,
                    total_events INTEGER DEFAULT 0,
                    failed_auths INTEGER DEFAULT 0,
                    alert_hits INTEGER DEFAULT 0,
                    first_seen TEXT NOT NULL,
                    last_seen TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS host_baselines (
                    host TEXT NOT NULL,
                    kind TEXT NOT NULL,
                    value TEXT NOT NULL,
                    seen_count INTEGER DEFAULT 1,
                    first_seen TEXT NOT NULL,
                    last_seen TEXT NOT NULL,
                    PRIMARY KEY (host, kind, value)
                );
                CREATE TABLE IF NOT EXISTS alert_history (
                    alert_hash TEXT PRIMARY KEY,
                    detected_at TEXT NOT NULL,
                    source_file TEXT NOT NULL,
                    line_no INTEGER DEFAULT 0,
                    rule_id TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    title TEXT NOT NULL,
                    src_ip TEXT DEFAULT '',
                    user TEXT DEFAULT '-',
                    evidence TEXT NOT NULL
                );
                """
            )

    def read_new_file_chunk(self, file_path: Path) -> Tuple[str, int]:
        """Read only un-scanned appended lines from a file (handles log rotation cleanly).

        Returns (new_text, starting_line_number_1_based).
        """
        resolved = str(file_path.resolve())
        stat = file_path.stat()
        size = stat.st_size
        inode = getattr(stat, "st_ino", 0)

        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT inode, file_size, byte_offset, head_hash FROM file_cursors WHERE file_path = ?",
                (resolved,),
            ).fetchone()

            offset = 0
            start_line = 1
            if row and row["byte_offset"] <= size:
                prev_offset = int(row["byte_offset"])
                compare_len = min(512, prev_offset)
                with file_path.open("rb") as f:
                    prefix_hash = hashlib.sha256(f.read(compare_len)).hexdigest() if compare_len > 0 else ""
                if (inode == 0 or row["inode"] == inode) and (compare_len == 0 or prefix_hash == row["head_hash"]):
                    offset = prev_offset

            with file_path.open("rb") as f:
                if offset > 0:
                    f.seek(0)
                    prior = f.read(offset)
                    start_line = prior.count(b"\n") + 1
                else:
                    f.seek(0)
                chunk = f.read()

            new_offset = offset + len(chunk)
            new_head_len = min(512, new_offset)
            with file_path.open("rb") as f:
                new_head_hash = hashlib.sha256(f.read(new_head_len)).hexdigest() if new_head_len > 0 else ""

            conn.execute(
                """
                INSERT INTO file_cursors(file_path, inode, file_size, byte_offset, head_hash, last_scanned)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(file_path) DO UPDATE SET
                    inode=excluded.inode,
                    file_size=excluded.file_size,
                    byte_offset=excluded.byte_offset,
                    head_hash=excluded.head_hash,
                    last_scanned=excluded.last_scanned
                """,
                (resolved, inode, size, new_offset, new_head_hash, _now_iso()),
            )

        return chunk.decode("utf-8", errors="replace"), start_line

    def reset_file_cursor(self, file_path: Optional[Path] = None) -> None:
        with self._lock, self._connect() as conn:
            if file_path is None:
                conn.execute("DELETE FROM file_cursors")
            else:
                conn.execute("DELETE FROM file_cursors WHERE file_path = ?", (str(file_path.resolve()),))

    def record_observations(self, events: List[Dict[str, Any]], alerts: List[Dict[str, Any]]) -> None:
        now = _now_iso()
        alert_ips: Dict[str, int] = {}
        for al in alerts:
            ip = (al.get("src_ip") or "").strip()
            if ip and ip not in ("-", "local"):
                alert_ips[ip] = alert_ips.get(ip, 0) + 1

        with self._lock, self._connect() as conn:
            for ev in events:
                ip = (ev.get("src_ip") or "").strip()
                if ip and ip not in ("-", "local"):
                    failed = 1 if ev.get("event_type") in ("ssh_failure", "win_logon_failure") else 0
                    conn.execute(
                        """
                        INSERT INTO actor_memory(src_ip, total_events, failed_auths, alert_hits, first_seen, last_seen)
                        VALUES (?, 1, ?, ?, ?, ?)
                        ON CONFLICT(src_ip) DO UPDATE SET
                            total_events = actor_memory.total_events + 1,
                            failed_auths = actor_memory.failed_auths + excluded.failed_auths,
                            last_seen = excluded.last_seen
                        """,
                        (ip, failed, 0, now, now),
                    )
                host = ev.get("host") or "unknown"
                if ev.get("source_type") == "process_audit" and ev.get("comm"):
                    conn.execute(
                        """
                        INSERT INTO host_baselines(host, kind, value, seen_count, first_seen, last_seen)
                        VALUES (?, 'process', ?, 1, ?, ?)
                        ON CONFLICT(host, kind, value) DO UPDATE SET
                            seen_count = host_baselines.seen_count + 1,
                            last_seen = excluded.last_seen
                        """,
                        (host, ev["comm"], now, now),
                    )
                elif ev.get("source_type") == "network_socket" and ev.get("state") == "LISTEN":
                    port_val = str(ev.get("local_port") or "")
                    if port_val and port_val != "0":
                        conn.execute(
                            """
                            INSERT INTO host_baselines(host, kind, value, seen_count, first_seen, last_seen)
                            VALUES (?, 'listen_port', ?, 1, ?, ?)
                            ON CONFLICT(host, kind, value) DO UPDATE SET
                                seen_count = host_baselines.seen_count + 1,
                                last_seen = excluded.last_seen
                            """,
                            (host, port_val, now, now),
                        )

            for ip, hits in alert_ips.items():
                conn.execute(
                    """
                    INSERT INTO actor_memory(src_ip, total_events, failed_auths, alert_hits, first_seen, last_seen)
                    VALUES (?, 0, 0, ?, ?, ?)
                    ON CONFLICT(src_ip) DO UPDATE SET
                        alert_hits = actor_memory.alert_hits + excluded.alert_hits,
                        last_seen = excluded.last_seen
                    """,
                    (ip, hits, now, now),
                )

            for al in alerts:
                src_file = str(al.get("source_file") or al.get("host") or "memory")
                line_no = int(al.get("line_no") or 0)
                raw_key = f"{src_file}|{line_no}|{al.get('rule_id')}|{al.get('evidence', '')[:160]}"
                ahash = hashlib.sha256(raw_key.encode("utf-8", errors="ignore")).hexdigest()[:24]
                conn.execute(
                    """
                    INSERT OR IGNORE INTO alert_history(
                        alert_hash, detected_at, source_file, line_no, rule_id, severity, title, src_ip, user, evidence
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        ahash,
                        now,
                        src_file,
                        line_no,
                        str(al.get("rule_id", "")),
                        str(al.get("severity", "")),
                        str(al.get("title", "")),
                        str(al.get("src_ip", "")),
                        str(al.get("user", "-")),
                        str(al.get("evidence", ""))[:400],
                    ),
                )

    def get_repeat_offenders(self, min_alerts: int = 1) -> List[Dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                """
                SELECT src_ip, total_events, failed_auths, alert_hits, first_seen, last_seen
                FROM actor_memory
                WHERE alert_hits >= ? OR failed_auths >= 5
                ORDER BY alert_hits DESC, failed_auths DESC
                LIMIT 50
                """,
                (min_alerts,),
            ).fetchall()
        return [dict(r) for r in rows]

    def get_stats(self) -> Dict[str, Any]:
        with self._lock, self._connect() as conn:
            tracked_files = conn.execute("SELECT COUNT(*) FROM file_cursors").fetchone()[0]
            known_actors = conn.execute("SELECT COUNT(*) FROM actor_memory").fetchone()[0]
            baseline_items = conn.execute("SELECT COUNT(*) FROM host_baselines").fetchone()[0]
            stored_alerts = conn.execute("SELECT COUNT(*) FROM alert_history").fetchone()[0]
            recent_alerts = [
                dict(r)
                for r in conn.execute(
                    "SELECT detected_at, source_file, line_no, rule_id, severity, title, src_ip, user, evidence "
                    "FROM alert_history ORDER BY rowid DESC LIMIT 100"
                ).fetchall()
            ]
        return {
            "db_path": str(self.db_path),
            "tracked_files": tracked_files,
            "known_actors": known_actors,
            "baseline_items": baseline_items,
            "stored_alerts": stored_alerts,
            "recent_alerts": recent_alerts,
            "repeat_offenders": self.get_repeat_offenders(),
        }
