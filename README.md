<p align="center">
  <img src="docs/assets/socpulse-banner.svg" alt="SOCPulse Banner" width="100%" />
</p>

# SOCPulse — Live Host Telemetry, SIEM Log Triage & Incident Correlation

[![Python](https://img.shields.io/badge/Python-3.10%2B-blue?logo=python)](https://python.org)
[![Streamlit](https://img.shields.io/badge/Dashboard-Streamlit-red?logo=streamlit)](https://streamlit.io)
[![MITRE ATT&CK](https://img.shields.io/badge/Framework-MITRE%20ATT%26CK-0284c7)](rules/detection_rules.yaml)
[![Live Workbench](https://img.shields.io/badge/Live%20Site-Browser%20Triage-22d3ee)](https://little-sufi.github.io/SOCPulse/)
[![License](https://img.shields.io/badge/License-MIT-green)](LICENSE)

Created & Maintained by **[Amar Sufiyan KC (@Little-Sufi)](https://github.com/Little-Sufi)** | **[Portfolio](https://little-sufi.github.io/)**

---

## Executive Overview

**SOCPulse** is a defensive Security Operations Center (SOC) telemetry collector, SIEM log normalizer, and incident correlation platform engineered to inspect **live Linux host logs (`journalctl`, `/var/log/auth.log`, `ss` sockets, `ps` processes)** as well as **Windows Event Logs** and **Web Access Logs**, normalize telemetry into **Splunk Common Information Model (CIM)** JSON, suppress benign operational noise to eliminate false positives, correlate multi-stage attacks, and export analyst-ready HTML/Markdown incident reports.

---

## How SOCPulse Operates (Architecture & Pipeline)

```text
Live Host Telemetry / Log Files
  │  (journalctl, auth.log, ss -tunap, ps | Windows Event JSONL | HTTP Access Logs)
  ▼
1. Collector (socpulse/collector.py)
  │  Captures live host state non-destructively (handles permission boundaries safely)
  ▼
2. Parsers & CIM Normalizer (socpulse/parsers.py)
  │  Parses timestamps, users, processes, ports, Event IDs (4624/4625/4688/4720/4732)
  │  Normalizes events into Splunk Common Information Model (CIM) JSON
  ▼
3. Context-Aware Rule Engine (socpulse/detector.py + rules/detection_rules.yaml)
  │  Evaluates MITRE ATT&CK / Cyber Kill Chain rules AFTER applying allowlists
  │  Suppresses benign NetworkManager/IPv6 MLD chatter, loopback services, kube-probe healthchecks
  ▼
4. Incident Correlator & IOC Classifier (socpulse/correlator.py + socpulse/ioc.py)
  │  Chains brute-force failures + compromised login (T1110 -> T1078)
  │  Extracts and separates external vs. private/loopback IPv4 & IPv6 IOCs
  ▼
5. Multi-Format Output (socpulse/reporter.py, main.py, app.py)
     Generates HTML/Markdown Incident Reports + Splunk CIM JSON + Interactive Dashboards
```

---

## Quick Start on Kali Linux / Debian / Ubuntu / macOS (PEP 668 Safe)

Modern Debian/Kali Linux distributions enforce **PEP 668 (`externally-managed-environment`)**, which intentionally blocks running bare `pip install -r requirements.txt` against system Python. Always use `./run.sh` or a virtual environment (`.venv`).

### Option 1: One-Command Launcher (Recommended)

```bash
git clone https://github.com/Little-Sufi/SOCPulse.git
cd SOCPulse
chmod +x run.sh

# Interactive launcher (auto-manages .venv cleanly)
./run.sh

# Or run a specific mode directly:
./run.sh --live       # Live host telemetry triage in CLI
./run.sh --web-ui     # Built-in zero-dependency HTTP SOC dashboard (http://127.0.0.1:8765)
./run.sh --streamlit  # Full Streamlit SOC dashboard inside .venv
./run.sh --test       # Full pytest suite verification
```

### Option 2: Manual Virtual Environment Setup

```bash
git clone https://github.com/Little-Sufi/SOCPulse.git
cd SOCPulse
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

# Verify parser, zero-false-positive suppression, live host capture & web dashboard
pytest tests/ -v

# Capture and triage live host logs from this machine
python main.py --live --limit 500

# Launch Streamlit dashboard (or use built-in: python main.py --web-ui --live)
streamlit run app.py
```

> **Note:** On Kali/Debian where `python3-yaml` is already installed, `python3 main.py --live --limit 500` and `python3 main.py --web-ui --live` also work directly without `pip install` or `streamlit`.

### Option 3: Public Zero-Install Browser Workbench

Analyze logs directly in your browser without cloning anything at **[little-sufi.github.io/SOCPulse](https://little-sufi.github.io/SOCPulse/)**.

---

## Core Modules

| Module | Purpose | Key Mechanisms |
| :--- | :--- | :--- |
| `socpulse/collector.py` | Live Host Collector | Runs bounded `journalctl -n <limit>`, reads `/var/log/auth.log` if readable, captures `ss -tunap` sockets and `ps -eo` processes |
| `socpulse/parsers.py` | Log Parsing & Splunk CIM | Extracts structured fields (`src_ip`, `user`, `command`, `status_code`, `event_id`) and converts records to `to_splunk_cim()` |
| `socpulse/detector.py` | Rule Evaluation & Noise Suppression | Reads `rules/detection_rules.yaml`, checks context allowlists (e.g., `kube-probe`, localhost, authorized systemd tasks), tracks `suppressed_benign_events` |
| `socpulse/correlator.py` | Attack Chain Correlation | Links multi-event sequences (e.g., SSH brute-force followed by interactive login, Windows account creation + privilege group escalation) |
| `socpulse/ioc.py` | IPv4 & IPv6 IOC Extraction | Uses `ipaddress` validation to classify public external threat IPs vs. RFC-1918 / loopback addresses |
| `socpulse/reporter.py` | Report Generation | Writes `output/socpulse_incident_report.html`, `output/socpulse_incident_report.md`, `splunk_cim_events.json`, and `iocs.json` |
| `main.py` | CLI & Zero-Dependency Web UI | Supports `--live`, `--limit`, `--auth/--win/--web`, and `--web-ui --port 8765` |
| `app.py` | Streamlit Analyst Console | Interactive upload, live capture button, KPI metrics, ATT&CK breakdown, and downloadable reports |
