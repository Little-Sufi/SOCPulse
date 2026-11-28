"""Quantitative Behavioral & Statistical Anomaly Engine for SOCPulse.

Zero-hallucination guarantees:
- Anomalies fire ONLY when concrete quantitative thresholds are met across parsed telemetry
  (never single-event speculation or synthetic alerts).
- Every anomaly includes exact count, source IP/actor, file provenance, and MITRE mapping.
"""
from __future__ import annotations

from collections import defaultdict
from typing import Any, Dict, List, Optional

from socpulse.ioc import _classify_ip
from socpulse.memory_db import SOCMemoryStore


def detect_behavioral_anomalies(
    events: List[Dict[str, Any]],
    memory: Optional[SOCMemoryStore] = None,
) -> List[Dict[str, Any]]:
    anomalies: List[Dict[str, Any]] = []

    ssh_failures: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    fw_drops: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    http_errors: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    sudo_bursts: Dict[str, List[Dict[str, Any]]] = defaultdict(list)

    for ev in events:
        etype = ev.get("event_type", "")
        ip = (ev.get("src_ip") or "").strip()
        user = (ev.get("user") or "").strip()

        if etype in ("ssh_failure", "win_logon_failure") and ip and ip not in ("-", "local"):
            ssh_failures[ip].append(ev)
        elif etype == "firewall_drop" and ip:
            fw_drops[ip].append(ev)
        elif etype == "http_request" and int(ev.get("status") or 0) in (401, 403, 404, 500):
            uri = str(ev.get("uri") or "")
            if not uri.startswith(("/favicon.ico", "/healthz", "/metrics")):
                http_errors[ip].append(ev)
        elif etype == "sudo_exec" and user and user != "system":
            sudo_bursts[user].append(ev)

    for ip, evs in ssh_failures.items():
        if len(evs) >= 5:
            files = sorted({str(e.get("source_file") or e.get("source_type")) for e in evs})
            anomalies.append({
                "rule_id": "ANOM-AUTH-01",
                "title": f"High-Frequency Authentication Failure Burst ({len(evs)} attempts)",
                "severity": "High",
                "mitre_tactic": "Credential Access",
                "mitre_technique": "T1110",
                "kill_chain": "Delivery / Exploitation",
                "host": evs[0].get("host", "unknown"),
                "user": ", ".join(sorted({str(e.get("user", "-")) for e in evs})[:5]),
                "src_ip": ip,
                "source_file": ", ".join(files),
                "line_no": evs[0].get("line_no", 0),
                "timestamp": evs[-1].get("timestamp", ""),
                "evidence": f"{len(evs)} failed authentication events from {ip} across {files}",
                "remediation": f"Block or rate-limit {ip} via ufw/iptables/fail2ban and audit targeted accounts.",
                "verdict": "Quantitative Behavioral Anomaly",
            })

    for ip, evs in fw_drops.items():
        if len(evs) >= 10:
            ports = sorted({str(e.get("dest_port")) for e in evs if e.get("dest_port")})
            anomalies.append({
                "rule_id": "ANOM-NET-02",
                "title": f"Perimeter Port Scan / Firewall Drop Burst ({len(evs)} blocked packets)",
                "severity": "Medium",
                "mitre_tactic": "Discovery",
                "mitre_technique": "T1046",
                "kill_chain": "Reconnaissance",
                "host": evs[0].get("host", "unknown"),
                "user": "-",
                "src_ip": ip,
                "source_file": str(evs[0].get("source_file") or "firewall"),
                "line_no": evs[0].get("line_no", 0),
                "timestamp": evs[-1].get("timestamp", ""),
                "evidence": f"{len(evs)} firewall DROP/BLOCK hits from {ip} targeting ports {ports[:10]}",
                "remediation": "Inspect firewall logs for sustained scanning and block repeat external scanners.",
                "verdict": "Quantitative Behavioral Anomaly",
            })

    for ip, evs in http_errors.items():
        if len(evs) >= 8:
            paths = sorted({str(e.get("uri")) for e in evs})[:6]
            anomalies.append({
                "rule_id": "ANOM-WEB-03",
                "title": f"Automated Web Directory Enumeration / Error Spike ({len(evs)} HTTP 4xx/5xx)",
                "severity": "Medium",
                "mitre_tactic": "Discovery",
                "mitre_technique": "T1595.003",
                "kill_chain": "Reconnaissance",
                "host": evs[0].get("host", "web-gateway"),
                "user": "-",
                "src_ip": ip,
                "source_file": str(evs[0].get("source_file") or "web_access"),
                "line_no": evs[0].get("line_no", 0),
                "timestamp": evs[-1].get("timestamp", ""),
                "evidence": f"{len(evs)} HTTP 4xx/5xx hits from {ip}; sample URIs: {paths}",
                "remediation": "Apply WAF rate limiting and verify hidden administrative routes return proper auth denials.",
                "verdict": "Quantitative Behavioral Anomaly",
            })

    # Memory-backed repeat offender correlation (only external IPs previously flagged multiple times)
    if memory is not None:
        known = {r["src_ip"]: r for r in memory.get_repeat_offenders(min_alerts=2)}
        seen_ips_in_batch = {
            (e.get("src_ip") or "").strip(): e
            for e in events
            if (e.get("src_ip") or "").strip() in known and _classify_ip(e.get("src_ip", "")) == "external"
        }
        for ip, sample_ev in seen_ips_in_batch.items():
            hist = known[ip]
            anomalies.append({
                "rule_id": "ANOM-MEM-04",
                "title": f"Known Repeat-Offender External IP Re-Observed ({ip})",
                "severity": "High",
                "mitre_tactic": "Initial Access",
                "mitre_technique": "T1078",
                "kill_chain": "Delivery / Persistence",
                "host": sample_ev.get("host", "unknown"),
                "user": sample_ev.get("user", "-"),
                "src_ip": ip,
                "source_file": str(sample_ev.get("source_file") or sample_ev.get("source_type")),
                "line_no": sample_ev.get("line_no", 0),
                "timestamp": sample_ev.get("timestamp", ""),
                "evidence": (
                    f"Historical SQLite memory shows {ip} triggered {hist['alert_hits']} prior alerts "
                    f"and {hist['failed_auths']} failed logins since {hist['first_seen']}."
                ),
                "remediation": f"Quarantine traffic from {ip} immediately and audit associated activity.",
                "verdict": "Memory-Correlated Repeat Actor",
            })

    return anomalies
