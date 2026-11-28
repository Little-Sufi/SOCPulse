<p align="center">
  <img src="docs/assets/socpulse-banner.svg" alt="SOCPulse Banner" width="100%" />
</p>

# SOCPulse — Real-Time Local Host Telemetry, SIEM Log Triage & Incident Correlation

[![Python](https://img.shields.io/badge/Python-3.10%2B-blue?logo=python)](https://python.org)
[![Streamlit](https://img.shields.io/badge/Dashboard-Streamlit-red?logo=streamlit)](https://streamlit.io)
[![MITRE ATT&CK](https://img.shields.io/badge/Framework-MITRE%20ATT%26CK-0284c7)](rules/detection_rules.yaml)
[![Live Workbench](https://img.shields.io/badge/Browser%20Workbench-Client--Side%20Demo-22d3ee)](https://little-sufi.github.io/SOCPulse/)
[![License](https://img.shields.io/badge/License-MIT-green)](LICENSE)

Created & Maintained by **[Amar Sufiyan KC (@Little-Sufi)](https://github.com/Little-Sufi)** | **[Portfolio](https://little-sufi.github.io/)**

---

## Does SOCPulse Run Locally or in the Cloud?

**SOCPulse operates 100% locally on your own host machine.**

- **CLI / `--web-ui` / Streamlit Dashboard (`main.py`, `app.py`, `./run.sh`):** Runs purely on your local machine (`127.0.0.1`). It reads local OS telemetry directly via Linux tools (`journalctl`, `/var/log/auth.log`, `ss -tunap`, `ps`) or local log files you provide. **Zero logs, IPs, processes, or host telemetry ever leave your machine.**
- **Public Browser Workbench ([`little-sufi.github.io/SOCPulse`](https://little-sufi.github.io/SOCPulse/)):** Hosted statically on GitHub Pages purely as a zero-install **client-side JavaScript** log analyzer. Everything you paste or upload there runs locally inside your browser tab with no backend server.

---

## How SOCPulse Collects & Monitors Logs (Zero Static Data)

Every run dynamically executes live inspection commands on your Linux host (no static fake numbers):

1. **Systemd Journal (`journalctl -n <limit> --no-pager -o short`):** Reads the most recent live OS kernel, SSH, `sudo`, NetworkManager, and systemd daemon entries. Every new command or system event changes the captured feed immediately.
2. **Authentication Logs (`/var/log/auth.log` + optional `--tail <file>`):** Reads Linux SSH/sudo auth logs when readable by the active user (note: if running as a non-root user on Debian/Kali, `/var/log/auth.log` may show `permission_denied` in the UI telemetry bar — run with `sudo ./run.sh --web-ui` or read `systemd-journal` group permissions to unlock it).
3. **Network Sockets (`ss -tunap`):** Captures active listening ports and established TCP/UDP sessions in real time, extracting local/remote IPs and ports.
4. **Running Processes (`ps -eo pid,user,comm,args`):** Audits live processes for suspicious command invocations (e.g., `curl ... | sh`, `/dev/tcp/`).
5. **Real-Time Polling (`--web-ui`):** The local web workbench polls `GET /api/live` every `5s` or `10s` (configurable) to stream updated events, sockets, processes, noise-suppression counts, alerts, and MITRE ATT&CK correlations dynamically, plus accepts `POST /api/analyze` for ad-hoc log triage.

> **Why does a clean Kali host show `0 Alerts` and `0 Incidents`?**  
> On an uncompromised workstation, legitimate background traffic (`NetworkManager`, kernel IPv6 MLD chatter, `grep`/`pytest`, health probes) is intentionally suppressed as benign noise (`Noise Suppressed` counter) so analysts aren't flooded with false positives — while the **Live Event Feed**, **Active Sockets**, and **Running Processes** tabs still display real, continuously updating host activity. To verify alert detection live on your own machine, paste logs in **Paste & Analyze Logs** or switch to **Sample Attack Scenario**.

---

## Architecture & Pipeline

```text
Local Linux Host / Custom Log Files / Pasted Telemetry
  ├─ journalctl -n <N>
  ├─ /var/log/auth.log  (+ --tail <path>)
  ├─ ss -tunap          (live TCP/UDP sockets)
  └─ ps -eo pid,user,comm,args
          │
          ▼
1. Collector (socpulse/collector.py)
   Tracks per-source collection status & exact capture timestamp
          │
          ▼
2. Multi-Source Parsers & Splunk CIM (socpulse/parsers.py)
   Normalizes Linux logs, Windows Event JSONL (4624/4625/4688/4720/4732),
   HTTP Access Logs, ss sockets & ps processes -> Splunk CIM JSON
          │
          ▼
3. Context-Aware Rule Engine (socpulse/detector.py + rules/detection_rules.yaml)
   Suppresses benign system noise; flags MITRE ATT&CK T1059, T1571, T1190, T1136
          │
          ▼
4. Incident Correlation, Behavioral Anomalies & IOCs (socpulse/correlator.py, socpulse/anomaly.py, socpulse/ioc.py)
   Links brute-force failures + compromise (T1110 -> T1078), firewall/web bursts, and separates external vs. internal IPs
          │
          ▼
5. SQLite Persistent Memory & Continuous Folder Watcher (socpulse/memory_db.py, socpulse/folder_monitor.py)
   Tracks file byte offsets (zero duplicate alerts), host baselines, repeat-offender IPs, and real-time directory scans
          │
          ▼
6. Live Interfaces & Multi-File Upload (main.py, app.py, socpulse/reporter.py)
   Multi-file log upload, Folder Monitor tab, SQLite Memory explorer, Auto-refreshing Local Web UI (127.0.0.1:8765), Streamlit App, JSON/HTML/MD
```

---

## Multi-File Upload & Continuous Folder Watching

```bash
# Start Local Web Workbench (Multi-File Upload + Folder Monitor + SQLite Memory)
./run.sh --web-ui

# Monitor any custom folder continuously from CLI (incremental SQLite byte-offset memory)
python3 main.py --watch-dir /var/log --interval 4

# Analyze one or more specific log files directly
python3 main.py --files samples/linux_auth.log samples/windows_events.jsonl samples/web_access.log
```

---

## Installation & Setup (Kali Linux / Debian / Ubuntu / macOS)

Kali and modern Debian systems use **PEP 668 (`externally-managed-environment`)**, which blocks global `pip install`. Always use `./run.sh` or `.venv`.

### Option 1: One-Command Launcher (Recommended)

```bash
git clone https://github.com/Little-Sufi/SOCPulse.git
cd SOCPulse
chmod +x run.sh

# Launch real-time auto-refreshing local HTTP SOC Workbench (http://127.0.0.1:8765/)
./run.sh --web-ui

# Or run with sudo to include protected /var/log/auth.log & ss socket PIDs:
sudo ./run.sh --web-ui
```

Other launcher modes:
- `./run.sh --live` — Run a single live host triage snapshot in CLI (`json` summary + `output/` reports)
- `./run.sh --streamlit` — Auto-create `.venv`, install `requirements.txt`, and open Streamlit UI
- `./run.sh --test` — Run full automated `pytest` verification suite
- `./run.sh` — Interactive menu

### Option 2: Manual Virtual Environment Setup

```bash
git clone https://github.com/Little-Sufi/SOCPulse.git
cd SOCPulse
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

pytest tests/ -v
python main.py --web-ui --live --limit 500
# Or: streamlit run app.py
```

### Option 3: Custom Log File Monitoring

```bash
python3 main.py --web-ui --live --tail /var/log/syslog --limit 500
```
