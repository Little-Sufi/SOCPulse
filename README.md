<p align="center">
  <img src="docs/assets/socpulse-banner.svg" alt="SOCPulse Banner" width="100%" />
</p>

# SOCPulse — Defensive SIEM Log Triage, Detection & Incident Response Engine

[![Python](https://img.shields.io/badge/Python-3.10%2B-blue?logo=python)](https://python.org)
[![Streamlit](https://img.shields.io/badge/Dashboard-Streamlit-red?logo=streamlit)](https://streamlit.io)
[![MITRE ATT&CK](https://img.shields.io/badge/Framework-MITRE%20ATT%26CK-0284c7)](rules/sigma/soc_rules.yaml)
[![Live Workbench](https://img.shields.io/badge/Live%20Site-Browser%20Triage-22d3ee)](https://little-sufi.github.io/SOCPulse/)
[![License](https://img.shields.io/badge/License-MIT-green)](LICENSE)

Created & Maintained by **[Amar Sufiyan KC (@Little-Sufi)](https://github.com/Little-Sufi)** | **[Portfolio](https://little-sufi.github.io/)**

---

## Executive Overview

**SOCPulse** is a blue-team Security Operations Center (SOC) log ingestion, detection engineering, alert correlation, and incident triage platform built for analyzing **Linux Auth Logs**, **Windows Sysmon / Security Event Logs**, and **Web Access Logs**.

---

## Core Defensive Capabilities

1. **Multi-Source Log Ingestion & Splunk CIM Normalization (`socpulse/parsers.py`)**
   - Parses SSH/sudo `auth.log`, Windows Security (`4624`/`4625`) + Sysmon (`Event ID 1/3/11`) JSONL logs, and HTTP access logs.
   - Exports **Splunk Common Information Model (CIM)** JSON events ready for SIEM ingestion.
2. **Sigma YAML & YARA Signature Detection (`socpulse/detector.py`)**
   - Evaluates Sigma-style YAML rules (`rules/sigma/soc_rules.yaml`) and YARA signature rules (`rules/yara/payload_signatures.yar`) mapped to **MITRE ATT&CK** (`T1059.001`, `T1059.004`, `T1110`, `T1078`, `T1190`, `T1571`) and **Cyber Kill Chain** stages.
3. **Incident Correlation & Automated IOC Extraction (`socpulse/correlator.py`, `socpulse/ioc.py`)**
   - Correlates brute-force failures followed by successful authentication (`T1110 -> T1078`) and multi-alert attack chains into actionable Tier-1/Tier-2 SOC incidents.
   - Extracts external/internal IPs, URLs, MD5/SHA256 hashes, and targeted user accounts.
4. **Streamlit SOC Dashboard, CLI & Live Browser Workbench**
   - `app.py`: Interactive Streamlit dashboard with live alert tables, incident triage cards, and 1-click Splunk CIM / HTML / Markdown report downloads.
   - `main.py`: Headless CLI pipeline exporting JSON IOCs, Splunk CIM events, and HTML/Markdown IR reports.
   - **Live Browser Workbench:** Run log triage and export reports directly in your browser at **[little-sufi.github.io/SOCPulse](https://little-sufi.github.io/SOCPulse/)**.

---

## Quick Start & Testing

```bash
git clone https://github.com/Little-Sufi/SOCPulse.git
cd SOCPulse
pip install -r requirements.txt

# Run automated pytest verification suite
pytest tests/ -v

# Run CLI triage on built-in attack simulation logs
python3 main.py

# Launch Streamlit SOC dashboard
streamlit run app.py
```
