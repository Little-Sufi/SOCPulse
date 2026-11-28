#!/usr/bin/env python3
"""SOCPulse CLI & Zero-Dependency Web UI — Live Host Telemetry Collector, SIEM Log Triage & Incident Correlation."""
import argparse
import html
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import socket
import threading
import urllib.parse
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
        "_alerts_detail": alerts,
        "_incidents_detail": incidents,
    }


def render_web_dashboard(summary: dict, live_mode: bool, live_limit: int) -> str:
    """Render an interactive local SOC dashboard without external dependencies."""
    ext_ips = ", ".join(html.escape(ip) for ip in summary["iocs"].get("external_ips", [])) or "None"
    int_ips = ", ".join(html.escape(ip) for ip in summary["iocs"].get("internal_ips", [])[:12]) or "None"

    incidents_html = ""
    for inc in summary.get("_incidents_detail", []):
        techniques = ", ".join(html.escape(t) for t in inc.get("mitre_techniques", []))
        incidents_html += (
            f"<div class='card'>"
            f"<div class='badge'>{html.escape(inc.get('severity', 'HIGH'))}</div>"
            f"<h3>{html.escape(inc.get('incident_id', ''))} — {html.escape(inc.get('title', ''))}</h3>"
            f"<p><strong>MITRE ATT&amp;CK:</strong> {techniques}</p>"
            f"<p><strong>Recommended Action:</strong> {html.escape(inc.get('recommended_action', ''))}</p>"
            f"</div>"
        )
    if not incidents_html:
        incidents_html = "<div class='ok-box'>Clean baseline: 0 correlated multi-stage incidents detected.</div>"

    alerts_rows = ""
    for al in summary.get("_alerts_detail", []):
        alerts_rows += (
            f"<tr>"
            f"<td><span class='sev sev-{html.escape(al.get('severity', 'LOW').lower())}'>{html.escape(al.get('severity', ''))}</span></td>"
            f"<td><code>{html.escape(al.get('rule_id', ''))}</code></td>"
            f"<td>{html.escape(al.get('title', ''))}</td>"
            f"<td><code>{html.escape(al.get('mitre_technique', ''))}</code></td>"
            f"<td><code>{html.escape(al.get('src_ip', '-'))}</code></td>"
            f"<td>{html.escape(al.get('user', '-'))}</td>"
            f"<td>{html.escape(al.get('verdict', ''))}</td>"
            f"</tr>"
        )
    if not alerts_rows:
        alerts_rows = "<tr><td colspan='7'>Clean baseline: 0 actionable malicious alerts triggered.</td></tr>"

    active_live = "active" if live_mode else ""
    active_sample = "" if live_mode else "active"
    mode_label = f"Live Host Telemetry (limit={live_limit})" if live_mode else "Sample Attack Scenario (Linux Auth + Windows Events + Web Access)"

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>SOCPulse Local SOC Workbench</title>
<style>
  body {{ font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif; margin: 0; background: #0b1120; color: #e2e8f0; }}
  .wrap {{ max-width: 1140px; margin: 0 auto; padding: 24px 20px; }}
  .top {{ display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 12px; border-bottom: 1px solid #1e293b; padding-bottom: 16px; margin-bottom: 20px; }}
  h1 {{ margin: 0; font-size: 22px; color: #38bdf8; }}
  .sub {{ font-size: 13px; color: #94a3b8; margin-top: 4px; }}
  .nav a {{ display: inline-block; padding: 8px 14px; border-radius: 6px; text-decoration: none; font-size: 13px; font-weight: 600; background: #1e293b; color: #cbd5e1; margin-left: 6px; border: 1px solid #334155; }}
  .nav a.active {{ background: #0284c7; color: #fff; border-color: #38bdf8; }}
  .grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(190px, 1fr)); gap: 12px; margin-bottom: 20px; }}
  .kpi {{ background: #111827; border: 1px solid #1e293b; border-radius: 8px; padding: 14px; }}
  .kpi .lbl {{ font-size: 12px; color: #94a3b8; text-transform: uppercase; }}
  .kpi .val {{ font-size: 26px; font-weight: 700; color: #f8fafc; margin-top: 4px; }}
  .card {{ background: #111827; border: 1px solid #334155; border-left: 4px solid #ef4444; border-radius: 8px; padding: 14px 16px; margin-bottom: 12px; }}
  .badge {{ display: inline-block; font-size: 11px; font-weight: 700; padding: 2px 8px; border-radius: 999px; background: #7f1d1d; color: #fecaca; margin-bottom: 6px; }}
  .ok-box {{ background: #064e3b; border: 1px solid #059669; color: #a7f3d0; padding: 14px 16px; border-radius: 8px; margin-bottom: 16px; }}
  .ioc-box {{ background: #111827; border: 1px solid #1e293b; border-radius: 8px; padding: 14px 16px; margin-bottom: 18px; font-size: 13px; }}
  table {{ width: 100%; border-collapse: collapse; background: #111827; border: 1px solid #1e293b; border-radius: 8px; overflow: hidden; }}
  th, td {{ padding: 10px 12px; text-align: left; border-bottom: 1px solid #1e293b; font-size: 13px; }}
  th {{ background: #1e293b; color: #93c5fd; }}
  .sev {{ padding: 2px 7px; border-radius: 4px; font-weight: 700; font-size: 11px; }}
  .sev-critical {{ background: #7f1d1d; color: #fecaca; }}
  .sev-high {{ background: #7c2d12; color: #fed7aa; }}
  .sev-medium {{ background: #713f12; color: #fef08a; }}
  .sev-low {{ background: #1e3a8a; color: #bfdbfe; }}
  code {{ color: #38bdf8; }}
</style>
</head>
<body>
<div class="wrap">
  <div class="top">
    <div>
      <h1>SOCPulse Local Security Operations Workbench</h1>
      <div class="sub">Active Mode: {html.escape(mode_label)}</div>
    </div>
    <div class="nav">
      <a href="/?mode=live&amp;limit={live_limit}" class="{active_live}">Live Host Telemetry</a>
      <a href="/?mode=sample" class="{active_sample}">Sample Attack Logs</a>
      <a href="/api/summary?mode={'live' if live_mode else 'sample'}&amp;limit={live_limit}" target="_blank">JSON API</a>
    </div>
  </div>
  <div class="grid">
    <div class="kpi"><div class="lbl">Events Parsed</div><div class="val">{summary['events']}</div></div>
    <div class="kpi"><div class="lbl">Benign Noise Suppressed</div><div class="val">{summary['suppressed_benign_events']}</div></div>
    <div class="kpi"><div class="lbl">Actionable Alerts</div><div class="val">{summary['alerts']}</div></div>
    <div class="kpi"><div class="lbl">Correlated Incidents</div><div class="val">{summary['incidents']}</div></div>
  </div>
  <div class="ioc-box">
    <strong>External IOC IPs:</strong> <code>{ext_ips}</code> &nbsp;|&nbsp;
    <strong>Internal / Loopback IPs (sample):</strong> <code>{int_ips}</code>
  </div>
  <h2>Correlated Security Incidents</h2>
  {incidents_html}
  <h2>Detection Alerts</h2>
  <table>
    <thead><tr><th>Severity</th><th>Rule ID</th><th>Title</th><th>MITRE ATT&amp;CK</th><th>Source IP</th><th>User</th><th>Verdict</th></tr></thead>
    <tbody>{alerts_rows}</tbody>
  </table>
</div>
</body>
</html>"""


def make_web_handler(
    auth_log: Path,
    win_log: Path,
    web_log: Path,
    default_live: bool,
    default_limit: int,
    output_dir: Path,
):
    class SOCPulseHandler(BaseHTTPRequestHandler):
        def do_GET(self):
            parsed = urllib.parse.urlparse(self.path)
            qs = urllib.parse.parse_qs(parsed.query)
            mode_param = qs.get("mode", ["live" if default_live else "sample"])[0]
            live_mode = mode_param == "live"
            try:
                limit = max(10, min(5000, int(qs.get("limit", [str(default_limit)])[0])))
            except ValueError:
                limit = default_limit

            summary = run_triage(
                auth_log=auth_log,
                win_log=win_log,
                web_log=web_log,
                live_host=live_mode,
                live_limit=limit,
                output_dir=output_dir,
            )

            if parsed.path == "/api/summary":
                clean = {k: v for k, v in summary.items() if not k.startswith("_")}
                body = json.dumps(clean, indent=2).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return

            body = render_web_dashboard(summary, live_mode=live_mode, live_limit=limit).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format, *args):
            return

    return SOCPulseHandler


def serve_web_ui(
    auth_log: Path,
    win_log: Path,
    web_log: Path,
    live_host: bool,
    live_limit: int,
    output_dir: Path,
    host: str = "127.0.0.1",
    port: int = 8765,
):
    handler = make_web_handler(auth_log, win_log, web_log, live_host, live_limit, output_dir)
    server = ThreadingHTTPServer((host, port), handler)
    print(f"SOCPulse Web Workbench running at http://{host}:{port}/  (Ctrl+C to stop)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down SOCPulse Web Workbench.")
    finally:
        server.server_close()


def main():
    parser = argparse.ArgumentParser(description="SOCPulse Live Host & SIEM Triage CLI")
    parser.add_argument("--live", action="store_true", help="Capture and analyze live host journal, socket, and process logs")
    parser.add_argument("--limit", type=int, default=300, help="Number of live journal lines to capture")
    parser.add_argument("--auth", type=Path, default=BASE_DIR / "samples" / "linux_auth.log")
    parser.add_argument("--win", type=Path, default=BASE_DIR / "samples" / "windows_events.jsonl")
    parser.add_argument("--web", type=Path, default=BASE_DIR / "samples" / "web_access.log")
    parser.add_argument("--out", type=Path, default=BASE_DIR / "output")
    parser.add_argument("--web-ui", action="store_true", help="Start built-in zero-dependency local HTTP SOC dashboard")
    parser.add_argument("--port", type=int, default=8765, help="Port for --web-ui (default: 8765)")
    args = parser.parse_args()

    if args.web_ui:
        serve_web_ui(
            auth_log=args.auth,
            win_log=args.win,
            web_log=args.web,
            live_host=args.live,
            live_limit=args.limit,
            output_dir=args.out,
            port=args.port,
        )
        return

    summary = run_triage(
        auth_log=args.auth,
        win_log=args.win,
        web_log=args.web,
        live_host=args.live,
        live_limit=args.limit,
        output_dir=args.out,
    )
    clean_summary = {k: v for k, v in summary.items() if not k.startswith("_")}
    print(json.dumps(clean_summary, indent=2))


if __name__ == "__main__":
    main()
