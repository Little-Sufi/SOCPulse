#!/usr/bin/env python3
"""SOCPulse — Real-Time Local Telemetry, Multi-File Upload, Folder Watcher & SQLite Memory (Streamlit)."""
from pathlib import Path
import json
import streamlit as st

from main import BASE_DIR, run_triage
from socpulse.ai_assistant import analyze_soc_triage_with_ai
from socpulse.folder_monitor import FolderMonitor
from socpulse.memory_db import SOCMemoryStore

st.set_page_config(page_title="SOCPulse — Defensive SOC Workbench", layout="wide")
st.title("SOCPulse — Log Upload, Folder Watcher & SQLite Memory Workbench")
st.caption("100% Local Execution: upload log files, monitor any log folder continuously, or inspect live host telemetry.")

memory = SOCMemoryStore(BASE_DIR / "output" / "socpulse_memory.db")

with st.sidebar:
    st.header("Telemetry Input Mode")
    mode = st.radio(
        "Source Mode",
        [
            "Upload Log Files (Multi-Format)",
            "Monitor Log Folder (Auto-Watch)",
            "Live Host Capture (journalctl / ss / ps)",
            "Paste Raw Logs",
            "Sample Attack Scenario",
        ],
    )
    journal_limit = st.slider("Live Journal & Auth Lines", 50, 1000, 300, step=50)
    if st.button("Refresh Telemetry Now", use_container_width=True):
        st.rerun()

summary = None
folder_snapshot = None

if mode.startswith("Upload Log Files"):
    uploads = st.file_uploader(
        "Upload one or more log files (.log, .txt, .jsonl, .json, .csv, .syslog)",
        type=["log", "txt", "jsonl", "json", "csv", "syslog"],
        accept_multiple_files=True,
    )
    if uploads:
        files_payload = [(f.name, f.read().decode("utf-8", errors="replace")) for f in uploads]
        summary = run_triage(uploaded_files=files_payload, memory=memory)
    else:
        st.info("Select one or more local log files above to analyze them immediately.")
        summary = run_triage(
            auth_log=BASE_DIR / "samples" / "linux_auth.log",
            win_log=BASE_DIR / "samples" / "windows_events.jsonl",
            web_log=BASE_DIR / "samples" / "web_access.log",
            memory=memory,
        )
elif mode.startswith("Monitor Log Folder"):
    watch_dir_str = st.text_input("Local Folder Path to Monitor", value=str(BASE_DIR / "samples"))
    recursive = st.checkbox("Scan Subdirectories Recursively", value=True)
    mon = FolderMonitor(
        Path(watch_dir_str),
        memory,
        lambda fp, txt, sl: run_triage(uploaded_files=[(str(fp), txt)], memory=memory, start_line=sl),
        recursive=recursive,
    )
    folder_snapshot = mon.scan_once()
    all_files = [f for f in folder_snapshot.get("files", [])]
    st.success(
        f"Scanned folder `{folder_snapshot['folder']}` — "
        f"{folder_snapshot['files_monitored']} files tracked, "
        f"{folder_snapshot['new_events_this_cycle']} new events, "
        f"{folder_snapshot['new_alerts_this_cycle']} new alerts."
    )
    st.dataframe(all_files, use_container_width=True)
    summary = run_triage(live_host=True, live_limit=journal_limit, memory=memory)
elif mode == "Paste Raw Logs":
    pasted = st.text_area("Paste Linux auth/syslog, UFW firewall, Windows JSONL, or Apache/Nginx logs", height=160)
    summary = run_triage(custom_text=pasted, memory=memory)
elif mode.startswith("Live Host"):
    summary = run_triage(live_host=True, live_limit=journal_limit, memory=memory)
else:
    summary = run_triage(
        auth_log=BASE_DIR / "samples" / "linux_auth.log",
        win_log=BASE_DIR / "samples" / "windows_events.jsonl",
        web_log=BASE_DIR / "samples" / "web_access.log",
        memory=memory,
    )

st.info(
    f"**Captured:** `{summary['collected_at']}` | **Host:** `{summary['hostname']}` | "
    f"**Sources:** `{summary['collection_meta'].get('sources', {})}` | "
    f"**Breakdown:** `{summary['source_breakdown']}`"
)

c1, c2, c3, c4, c5 = st.columns(5)
c1.metric("Normalized Events", summary["events"])
c2.metric("Noise Suppressed", summary["suppressed_benign_events"])
c3.metric("Actionable Alerts", summary["alerts"])
c4.metric("Incidents Correlated", summary["incidents"])
c5.metric("Memory Known Actors", summary["memory_stats"]["known_actors"])

tab_feed, tab_alerts, tab_mem, tab_sock, tab_proc, tab_export, tab_ai = st.tabs([
    "Event Feed",
    "Incidents & Alerts",
    "SQLite Memory",
    "Active Sockets (ss)",
    "Running Processes (ps)",
    "IOCs & Reports",
    "AI Analyst",
])

with tab_feed:
    search = st.text_input("Filter events (keyword, file, user, IP)", "")
    rows = summary["recent_events"]
    if search.strip():
        q = search.lower()
        rows = [r for r in rows if q in json.dumps(r).lower()]
    st.dataframe(rows, use_container_width=True)

with tab_alerts:
    if not summary["incidents_detail"]:
        st.success("Clean baseline: 0 correlated security incidents detected.")
    for inc in summary["incidents_detail"]:
        st.error(f"[{inc['severity']}] {inc['incident_id']} — {inc['title']} | MITRE: {', '.join(inc['mitre_techniques'])}")
        st.caption(f"Recommended Response: {inc['recommended_action']}")
    st.dataframe(summary["alerts_detail"], use_container_width=True)

with tab_mem:
    st.json(memory.get_stats())

with tab_sock:
    st.dataframe(summary["sockets"], use_container_width=True)

with tab_proc:
    st.dataframe(summary["processes"], use_container_width=True)

with tab_export:
    st.json(summary["iocs"])
    st.write(f"Saved local report files under `output/`: `{summary['reports']}`")

with tab_ai:
    st.subheader("AI SOC Analyst & Command Assistant")
    soc_q = st.text_area(
        "Ask for incident triage, MITRE ATT&CK kill-chain summary, containment commands, or Splunk SPL queries",
        value="Analyze the correlated incidents and alerts, explain MITRE ATT&CK phases, and provide read-only Linux triage and Splunk SPL commands.",
        height=100,
    )
    if st.button("Run AI SOC Triage", key="socpulse_ai_btn"):
        ai_res = analyze_soc_triage_with_ai(summary, soc_q)
        st.caption(f"Provider: `{ai_res.get('provider')}` · Model: `{ai_res.get('model')}`")
        st.markdown(ai_res.get("analysis", "No response returned."))
