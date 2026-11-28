#!/usr/bin/env python3
"""SOCPulse — Real-Time Local Host Telemetry & SIEM Triage Dashboard (Streamlit)."""
from pathlib import Path
import json
import streamlit as st

from main import BASE_DIR, parse_mixed_raw_text, run_triage
from socpulse.parsers import to_splunk_cim
from socpulse.reporter import generate_html_report, generate_markdown_report

st.set_page_config(page_title="SOCPulse — Defensive SOC Workbench", layout="wide")
st.title("SOCPulse — Real-Time Local Host Telemetry & SIEM Triage Workbench")
st.caption("100% Local Execution: collects live logs from your host (journalctl / auth.log / ss / ps) or uploaded files with zero external cloud transmission.")

with st.sidebar:
    st.header("Telemetry Input Mode")
    mode = st.radio(
        "Source Mode",
        ["Live Host Capture (journalctl / ss / ps)", "Sample / Uploaded Logs", "Paste Raw Logs"],
    )
    journal_limit = st.slider("Live Journal & Auth Lines", 50, 1000, 300, step=50)
    tail_path_str = st.text_input("Optional Extra Local Log Path", value="")
    if st.button("Refresh Telemetry Now", use_container_width=True):
        st.rerun()
    st.divider()
    auth_up = st.file_uploader("Upload Linux auth.log / journal", type=["log", "txt"])
    win_up = st.file_uploader("Upload Windows Event JSONL", type=["jsonl", "json", "txt"])
    web_up = st.file_uploader("Upload Web Access Log", type=["log", "txt"])

pasted_logs = ""
if mode == "Paste Raw Logs":
    pasted_logs = st.text_area(
        "Paste Linux auth/syslog, Windows JSONL, or Web Access Log lines",
        height=160,
        placeholder="Nov 28 20:41:01 kali sshd[3101]: Failed password for root from 198.51.100.77 port 41110 ssh2",
    )
    summary = run_triage(custom_text=pasted_logs)
elif mode.startswith("Live Host"):
    tail_p = Path(tail_path_str).expanduser() if tail_path_str.strip() else None
    summary = run_triage(live_host=True, live_limit=journal_limit, tail_file=tail_p)
else:
    if auth_up or win_up or web_up:
        combined = ""
        if auth_up:
            combined += auth_up.read().decode("utf-8", errors="replace") + "\n"
        if win_up:
            combined += win_up.read().decode("utf-8", errors="replace") + "\n"
        if web_up:
            combined += web_up.read().decode("utf-8", errors="replace") + "\n"
        summary = run_triage(custom_text=combined)
    else:
        summary = run_triage(
            auth_log=BASE_DIR / "samples" / "linux_auth.log",
            win_log=BASE_DIR / "samples" / "windows_events.jsonl",
            web_log=BASE_DIR / "samples" / "web_access.log",
        )

st.info(
    f"**Captured:** `{summary['collected_at']}` | **Host:** `{summary['hostname']}` | "
    f"**Sources:** `{summary['collection_meta'].get('sources', {})}` | "
    f"**Breakdown:** `{summary['source_breakdown']}`"
)

c1, c2, c3, c4 = st.columns(4)
c1.metric("Normalized Events", summary["events"])
c2.metric("Benign Noise Suppressed", summary["suppressed_benign_events"])
c3.metric("Actionable Alerts", summary["alerts"])
c4.metric("Correlated Incidents", summary["incidents"])

tab_feed, tab_sock, tab_proc, tab_alerts, tab_export = st.tabs([
    "Live Event Feed",
    "Active Sockets (ss)",
    "Running Processes (ps)",
    "Incidents & Alerts",
    "IOCs & Reports",
])

with tab_feed:
    search = st.text_input("Filter live events (keyword, user, IP, service)", "")
    rows = summary["recent_events"]
    if search.strip():
        q = search.lower()
        rows = [r for r in rows if q in json.dumps(r).lower()]
    st.dataframe(rows, use_container_width=True)

with tab_sock:
    st.dataframe(summary["sockets"], use_container_width=True)

with tab_proc:
    st.dataframe(summary["processes"], use_container_width=True)

with tab_alerts:
    if not summary["incidents_detail"]:
        st.success("Clean baseline: 0 correlated security incidents detected.")
    for inc in summary["incidents_detail"]:
        st.error(f"[{inc['severity']}] {inc['incident_id']} — {inc['title']} | MITRE: {', '.join(inc['mitre_techniques'])}")
        st.caption(f"Recommended Response: {inc['recommended_action']}")
    st.dataframe(summary["alerts_detail"], use_container_width=True)

with tab_export:
    col_a, col_b = st.columns(2)
    with col_a:
        st.json(summary["iocs"])
    with col_b:
        st.write(f"Saved local report files under `output/`: `{summary['reports']}`")
