"""Generates clean HTML and Markdown SOC Incident Triage Reports."""
from datetime import datetime
import html
from pathlib import Path
from typing import Dict, List, Any


def generate_markdown_report(
    events: List[Dict[str, Any]],
    alerts: List[Dict[str, Any]],
    incidents: List[Dict[str, Any]],
    iocs: Dict[str, List[str]],
    suppressed: int = 0,
) -> str:
    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    lines = [
        f"# SOCPulse Incident Triage Report ({ts})",
        "",
        "## Executive Summary",
        f"- **Total Events Analyzed:** {len(events)}",
        f"- **Benign System Noise Suppressed:** {suppressed}",
        f"- **Actionable Alerts Triggered:** {len(alerts)}",
        f"- **Correlated Security Incidents:** {len(incidents)}",
        f"- **External IOC IPs:** {', '.join(iocs.get('external_ips', [])) or 'None'}",
        "",
        "## Correlated Security Incidents",
    ]
    if not incidents:
        lines.append("- No correlated multi-stage incidents detected.")
    for inc in incidents:
        lines.extend([
            f"### [{inc['severity']}] {inc['incident_id']}: {inc['title']}",
            f"- **MITRE ATT&CK:** {', '.join(inc['mitre_techniques'])}",
            f"- **Recommended Action:** {inc['recommended_action']}",
            "",
        ])
    lines.append("## Triggered Detection Alerts")
    if not alerts:
        lines.append("- Clean baseline: 0 malicious alerts triggered.")
    for al in alerts:
        lines.extend([
            f"- **[{al['severity']}] {al['rule_id']} — {al['title']}**",
            f"  - Host: `{al['host']}` | User: `{al['user']}` | Src IP: `{al['src_ip']}` | ATT&CK: `{al['mitre_technique']}`",
            f"  - Evidence: `{str(al['evidence'])[:200]}`",
        ])
    return "\n".join(lines) + "\n"


def generate_html_report(
    events: List[Dict[str, Any]],
    alerts: List[Dict[str, Any]],
    incidents: List[Dict[str, Any]],
    iocs: Dict[str, List[str]],
    suppressed: int = 0,
) -> str:
    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    inc_cards = "".join(
        f"<div class='card'><h3>[{html.escape(str(inc['severity']))}] {html.escape(str(inc['incident_id']))} — {html.escape(str(inc['title']))}</h3>"
        f"<p><strong>MITRE ATT&CK:</strong> {html.escape(', '.join(inc['mitre_techniques']))}</p>"
        f"<p><strong>Response:</strong> {html.escape(str(inc['recommended_action']))}</p></div>"
        for inc in incidents
    ) or "<p>No correlated security incidents detected.</p>"
    al_rows = "".join(
        f"<tr><td>{html.escape(str(al['severity']))}</td><td>{html.escape(str(al['rule_id']))}</td><td>{html.escape(str(al['title']))}</td>"
        f"<td>{html.escape(str(al['mitre_technique']))}</td><td><code>{html.escape(str(al['src_ip']))}</code></td><td>{html.escape(str(al['verdict']))}</td></tr>"
        for al in alerts
    ) or "<tr><td colspan='6'>Clean baseline: 0 alerts triggered.</td></tr>"
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>SOCPulse Incident Report</title>
<style>body{{font-family:Arial,sans-serif;max-width:1050px;margin:24px auto;padding:0 16px;color:#0f172a}}
.card{{border:1px solid #cbd5e1;border-left:5px solid #dc2626;padding:12px 16px;border-radius:6px;margin:10px 0;background:#f8fafc}}
table{{width:100%;border-collapse:collapse;margin-top:12px}}th,td{{border:1px solid #cbd5e1;padding:8px;text-align:left;font-size:14px}}
th{{background:#0f172a;color:#fff}}</style></head>
<body><h1>SOCPulse Security Operations Report ({html.escape(ts)})</h1>
<p><strong>Events:</strong> {len(events)} | <strong>Suppressed Noise:</strong> {suppressed} | <strong>Alerts:</strong> {len(alerts)} | <strong>Incidents:</strong> {len(incidents)} | <strong>External IPs:</strong> {html.escape(', '.join(iocs.get('external_ips', [])) or 'None')}</p>
<h2>Correlated Incidents</h2>{inc_cards}
<h2>Detection Alerts</h2><table><thead><tr><th>Severity</th><th>Rule</th><th>Title</th><th>ATT&amp;CK</th><th>Source IP</th><th>Verdict</th></tr></thead><tbody>{al_rows}</tbody></table>
</body></html>"""


def save_reports(output_dir: Path, events, alerts, incidents, iocs, suppressed: int = 0) -> Dict[str, Path]:
    output_dir.mkdir(parents=True, exist_ok=True)
    md_p = output_dir / "socpulse_incident_report.md"
    html_p = output_dir / "socpulse_incident_report.html"
    md_p.write_text(generate_markdown_report(events, alerts, incidents, iocs, suppressed), encoding="utf-8")
    html_p.write_text(generate_html_report(events, alerts, incidents, iocs, suppressed), encoding="utf-8")
    return {"markdown": md_p, "html": html_p}
