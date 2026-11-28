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

**SOCPulse** is a defensive Security Operations Center (SOC) telemetry collector, SIEM log normalizer, and incident correlation platform built for analyzing **live Linux host logs (`journalctl`, `/var/log/auth.log`, `ss` sockets, `ps` processes)**, **Windows Event Logs**, and **Web Access Logs** with false-positive suppression.

---

## Core Capabilities

1. **Live Host Telemetry Collection (`socpulse/collector.py`)**
   - Captures live Linux `journalctl` entries, `/var/log/auth.log`, active network sockets (`ss -tunap`), and running processes (`ps`).
2. **Multi-Source Parsing & Splunk CIM Export (`socpulse/parsers.py`)**
   - Normalizes Linux auth/journal, Windows Security Event IDs (`4624`, `4625`, `4688`, `4720`, `4732`), socket states, and HTTP requests into **Splunk Common Information Model (CIM)** JSON events.
3. **Context-Aware Detection & False-Positive Suppression (`socpulse/detector.py`)**
   - Evaluates YAML detection rules (`rules/detection_rules.yaml`) mapped to **MITRE ATT&CK** and **Cyber Kill Chain** while suppressing benign loopback health probes, kernel IPv6 MLD chatter, and normal system traffic.
4. **Incident Correlation & IPv4/IPv6 IOC Extraction (`socpulse/correlator.py`, `socpulse/ioc.py`)**
   - Correlates brute-force authentication failures followed by successful login (`T1110 -> T1078`) and multi-stage attack chains; classifies external vs. internal/loopback IPv4 & IPv6 IOCs.
5. **CLI (`main.py`), Streamlit Dashboard (`app.py`) & Browser Workbench**
   - Try the interactive browser analyzer live at **[little-sufi.github.io/SOCPulse](https://little-sufi.github.io/SOCPulse/)**.

---

## Quick Start & Verification

```bash
git clone https://github.com/Little-Sufi/SOCPulse.git
cd SOCPulse
pip install -r requirements.txt

# Run automated pytest verification (includes live host zero-false-positive check)
pytest tests/ -v

# Capture and triage live host logs from this machine
python3 main.py --live --limit 500

# Launch interactive Streamlit SOC dashboard
streamlit run app.py
```
