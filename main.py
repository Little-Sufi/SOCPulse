#!/usr/bin/env python3
"""SOCPulse CLI — Run SIEM Log Triage, Sigma/YARA Detection, Correlation & Reporting."""
import argparse
import json
from pathlib import Path

from socpulse.correlator import correlate_incidents
from socpulse.detector import evaluate_events
from socpulse.ioc import extract_iocs
from socpulse.parsers import parse_linux_auth, parse_web_access, parse_windows_sysmon, to_splunk_cim
from socpulse.reporter import save_reports

BASE_DIR = Path(__file__).resolve().parent


def run_triage(
    auth_log: Path | None = None,
    sysmon_log: Path | None = None,
    web_log: Path | None = None,
    output_dir: Path = BASE_DIR / "output",
):
    events = []
    if auth_log and auth_log.exists():
        events.extend(parse_linux_auth(auth_log.read_text(encoding="utf-8")))
    if sysmon_log and sysmon_log.exists():
        events.extend(parse_windows_sysmon(sysmon_log.read_text(encoding="utf-8")))
    if web_log and web_log.exists():
        events.extend(parse_web_access(web_log.read_text(encoding="utf-8")))

    alerts = evaluate_events(
        events,
        BASE_DIR / "rules" / "sigma" / "soc_rules.yaml",
        BASE_DIR / "rules" / "yara" / "payload_signatures.yar",
    )
    incidents = correlate_incidents(events, alerts)
    iocs = extract_iocs(events)
    cim_events = to_splunk_cim(events)

    output_dir.mkdir(parents=True, exist_ok=True)
    (output_dir / "splunk_cim_events.json").write_text(json.dumps(cim_events, indent=2), encoding="utf-8")
    (output_dir / "iocs.json").write_text(json.dumps(iocs, indent=2), encoding="utf-8")
    reports = save_reports(output_dir, events, alerts, incidents, iocs)
    return {
        "events": len(events),
        "alerts": len(alerts),
        "incidents": len(incidents),
        "iocs": iocs,
        "reports": {k: str(v) for k, v in reports.items()},
    }


def main():
    parser = argparse.ArgumentParser(description="SOCPulse Defensive SIEM Triage & Detection CLI")
    parser.add_argument("--auth", type=Path, default=BASE_DIR / "samples" / "linux_auth.log")
    parser.add_argument("--sysmon", type=Path, default=BASE_DIR / "samples" / "windows_sysmon.jsonl")
    parser.add_argument("--web", type=Path, default=BASE_DIR / "samples" / "web_access.log")
    parser.add_argument("--out", type=Path, default=BASE_DIR / "output")
    args = parser.parse_args()

    summary = run_triage(args.auth, args.sysmon, args.web, args.out)
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
