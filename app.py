#!/usr/bin/env python3
"""SOCPulse — Live Host Telemetry & SIEM Triage Dashboard."""
from pathlib import Path
import json
import socket
import streamlit as st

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
from socpulse.reporter import generate_html_report, generate_markdown_report

BASE_DIR = Path(__file__).resolve().parent
st.set_page_config(page_title="SOCPulse — Defensive SOC Workbench", layout="wide")
st.title("SOCPulse — Live Host Telemetry & SIEM Triage Workbench")

with st.sidebar:
    st.header("Telemetry Input Mode")
    mode = st.radio("Source Mode", ["Live Host Capture (journalctl / ss / ps)", "Sample / Uploaded Logs"])
    journal_limit = st.slider("Live Journal Lines", 50, 1000, 300, step=50)
    auth_up = st.file_uploader("Upload Linux auth.log / journal", type=["log", "txt"])
    win_up = st.file_uploader("Upload Windows Event JSONL", type=["jsonl", "json", "txt"])
    web_up = st.file_uploader("Upload Web Access Log", type=["log", "txt"])

events = []
if mode.startswith("Live Host"):
    raw = collect_live_host_telemetry(limit=journal_limit)
    host = socket.gethostname()
    if raw.get("journal"):
        events.extend(parse_linux_logs(raw["journal"], source_type="linux_journal"))
    if raw.get("auth"):
        events.extend(parse_linux_logs(raw["auth"], source_type="linux_auth"))
    if raw.get("sockets"):
        events.extend(parse_ss_sockets(raw["sockets"], host=host))
    if raw.get("processes"):
        events.extend(parse_processes(raw["processes"], host=host))
else:
    events.extend(parse_linux_logs(auth_up.read().decode("utf-8", errors="replace") if auth_up else (BASE_DIR / "samples" / "linux_auth.log").read_text(encoding="utf-8"), source_type="linux_auth"))
    events.extend(parse_windows_events(win_up.read().decode("utf-8", errors="replace") if win_up else (BASE_DIR / "samples" / "windows_events.jsonl").read_text(encoding="utf-8")))
    events.extend(parse_web_access(web_up.read().decode("utf-8", errors="replace") if web_up else (BASE_DIR / "samples" / "web_access.log").read_text(encoding="utf-8")))

det = evaluate_events(events, BASE_DIR / "rules" / "detection_rules.yaml")
alerts = det["alerts"]
suppressed = det["suppressed_benign_events"]
incidents = correlate_incidents(events, alerts)
iocs = extract_iocs(events)

c1, c2, c3, c4 = st.columns(4)
c1.metric("Normalized Events", len(events))
c2.metric("Benign Noise Suppressed", suppressed)
c3.metric("Actionable Alerts", len(alerts))
c4.metric("Correlated Incidents", len(incidents))

st.subheader("Correlated Security Incidents")
if not incidents:
    st.success("Clean baseline: 0 correlated security incidents detected.")
for inc in incidents:
    st.error(f"[{inc['severity']}] {inc['incident_id']} — {inc['title']} | MITRE: {', '.join(inc['mitre_techniques'])}")
    st.caption(f"Recommended Response: {inc['recommended_action']}")

st.subheader("Detection Alerts")
st.dataframe(alerts, use_container_width=True)

st.subheader("Extracted IOCs & Splunk CIM Export")
col_a, col_b = st.columns(2)
with col_a:
    st.json(iocs)
with col_b:
    st.download_button("Download Splunk CIM JSON", json.dumps(to_splunk_cim(events), indent=2), "splunk_cim_events.json", "application/json")
    st.download_button("Download HTML Incident Report", generate_html_report(events, alerts, incidents, iocs, suppressed), "socpulse_report.html", "text/html")
    st.download_button("Download Markdown Incident Report", generate_markdown_report(events, alerts, incidents, iocs, suppressed), "socpulse_report.md", "text/markdown")
