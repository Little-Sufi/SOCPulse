#!/usr/bin/env python3
"""SOCPulse CLI — Live Host Telemetry Collector, SIEM Log Triage & Incident Correlation."""
import argparse
import json
import socket
from pathlib import Path

from socpulse.collector import collect_live_host_telemetry
from socpulse.correlator import correlate_incidents
from socpulse.detector import evaluate_events
from socpulse.ioc import extract_iocs
from socpulse.parsers import (
    parse_linux_logs,
    parse_processes,
    parse_ss_sockets,
    parse_web_access,
    parse_windows_events,
    to_splunk_cim,
)
from socpulse.reporter import save_reports

BASE_DIR = Path(__file__).resolve().parent


def run_triage(
    auth_log: Path | None = None,
    win_log: Path | None = None,
    web_log: Path | None = None,
    live_host: bool = False,
    live_limit: int = 300,
    output_dir: Path = BASE_DIR / "output",
):
    events = []
    hostname = socket.gethostname()

    if live_host:
        raw = collect_live_host_telemetry(limit=live_limit)
        if raw.get("journal"):
            events.extend(parse_linux_logs(raw["journal"], source_type="linux_journal"))
        if raw.get("auth"):
            events.extend(parse_linux_logs(raw["auth"], source_type="linux_auth"))
        if raw.get("sockets"):
            events.extend(parse_ss_sockets(raw["sockets"], host=hostname))
        if raw.get("processes"):
            events.extend(parse_processes(raw["processes"], host=hostname))
    else:
        if auth_log and auth_log.exists():
            events.extend(parse_linux_logs(auth_log.read_text(encoding="utf-8"), source_type="linux_auth"))
        if win_log and win_log.exists():
            events.extend(parse_windows_events(win_log.read_text(encoding="utf-8")))
        if web_log and web_log.exists():
            events.extend(parse_web_access(web_log.read_text(encoding="utf-8")))

    det = evaluate_events(events, BASE_DIR / "rules" / "detection_rules.yaml")
    alerts = det["alerts"]
    suppressed = det["suppressed_benign_events"]
    incidents = correlate_incidents(events, alerts)
    iocs = extract_iocs(events)
    cim_events = to_splunk_cim(events)

    output_dir.mkdir(parents=True, exist_ok=True)
    (output_dir / "splunk_cim_events.json").write_text(json.dumps(cim_events, indent=2), encoding="utf-8")
    (output_dir / "iocs.json").write_text(json.dumps(iocs, indent=2), encoding="utf-8")
    reports = save_reports(output_dir, events, alerts, incidents, iocs, suppressed=suppressed)
    return {
        "mode": "live_host" if live_host else "log_files",
        "events": len(events),
        "suppressed_benign_events": suppressed,
        "alerts": len(alerts),
        "incidents": len(incidents),
        "iocs": iocs,
        "alert_titles": [a["title"] for a in alerts],
        "reports": {k: str(v) for k, v in reports.items()},
    }


def main():
    parser = argparse.ArgumentParser(description="SOCPulse Live Host & SIEM Triage CLI")
    parser.add_argument("--live", action="store_true", help="Capture and analyze live host journal, socket, and process logs")
    parser.add_argument("--limit", type=int, default=300, help="Number of live journal lines to capture")
    parser.add_argument("--auth", type=Path, default=BASE_DIR / "samples" / "linux_auth.log")
    parser.add_argument("--win", type=Path, default=BASE_DIR / "samples" / "windows_events.jsonl")
    parser.add_argument("--web", type=Path, default=BASE_DIR / "samples" / "web_access.log")
    parser.add_argument("--out", type=Path, default=BASE_DIR / "output")
    args = parser.parse_args()

    summary = run_triage(
        auth_log=args.auth,
        win_log=args.win,
        web_log=args.web,
        live_host=args.live,
        live_limit=args.limit,
        output_dir=args.out,
    )
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
