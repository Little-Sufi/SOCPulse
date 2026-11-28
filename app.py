#!/usr/bin/env python3
"""SOCPulse — Interactive SOC Analyst Triage & Incident Response Dashboard."""
from pathlib import Path
import json
import streamlit as st

from socpulse.correlator import correlate_incidents
from socpulse.detector import evaluate_events
from socpulse.ioc import extract_iocs
from socpulse.parsers import parse_linux_auth, parse_web_access, parse_windows_sysmon, to_splunk_cim
from socpulse.reporter import generate_html_report, generate_markdown_report

BASE_DIR = Path(__file__).resolve().parent
st.set_page_config(page_title="SOCPulse — Defensive SOC Workbench", layout="wide")
st.title("SOCPulse — Defensive SIEM Triage & Incident Response Workbench")

with st.sidebar:
    st.header("Log Telemetry Sources")
    use_samples = st.checkbox("Load built-in attack simulation logs", value=True)
    auth_up = st.file_uploader("Upload Linux auth.log", type=["log", "txt"])
    sysmon_up = st.file_uploader("Upload Windows Sysmon/Event JSONL", type=["jsonl", "json", "txt"])
    web_up = st.file_uploader("Upload Web Access Log", type=["log", "txt"])

events = []
if auth_up:
    events.extend(parse_linux_auth(auth_up.read().decode("utf-8", errors="replace")))
elif use_samples:
    events.extend(parse_linux_auth((BASE_DIR / "samples" / "linux_auth.log").read_text(encoding="utf-8")))

if sysmon_up:
    events.extend(parse_windows_sysmon(sysmon_up.read().decode("utf-8", errors="replace")))
elif use_samples:
    events.extend(parse_windows_sysmon((BASE_DIR / "samples" / "windows_sysmon.jsonl").read_text(encoding="utf-8")))

if web_up:
    events.extend(parse_web_access(web_up.read().decode("utf-8", errors="replace")))
elif use_samples:
    events.extend(parse_web_access((BASE_DIR / "samples" / "web_access.log").read_text(encoding="utf-8")))

alerts = evaluate_events(events, BASE_DIR / "rules" / "sigma" / "soc_rules.yaml", BASE_DIR / "rules" / "yara" / "payload_signatures.yar")
incidents = correlate_incidents(events, alerts)
iocs = extract_iocs(events)

c1, c2, c3, c4 = st.columns(4)
c1.metric("Normalized Events", len(events))
c2.metric("Sigma / YARA Alerts", len(alerts))
c3.metric("Correlated Incidents", len(incidents))
c4.metric("External IOC IPs", len(iocs["external_ips"]))

st.subheader("Correlated Security Incidents")
for inc in incidents:
    st.error(f"[{inc['severity']}] {inc['incident_id']} — {inc['title']} | MITRE: {', '.join(inc['mitre_techniques'])}")
    st.caption(f"Recommended Response: {inc['recommended_action']}")

st.subheader("Triggered Alerts (Sigma & YARA)")
st.dataframe(alerts, use_container_width=True)

st.subheader("Extracted IOCs & Splunk CIM Export")
col_a, col_b = st.columns(2)
with col_a:
    st.json(iocs)
with col_b:
    st.download_button("Download Splunk CIM JSON", json.dumps(to_splunk_cim(events), indent=2), "splunk_cim_events.json", "application/json")
    st.download_button("Download HTML Incident Report", generate_html_report(events, alerts, incidents, iocs), "socpulse_report.html", "text/html")
    st.download_button("Download Markdown Incident Report", generate_markdown_report(events, alerts, incidents, iocs), "socpulse_report.md", "text/markdown")
