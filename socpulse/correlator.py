"""Correlates atomic events and alerts into multi-stage SOC incidents."""
from collections import defaultdict
from typing import Dict, List, Any


def correlate_incidents(events: List[Dict[str, Any]], alerts: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    incidents: List[Dict[str, Any]] = []

    # 1. Detect Brute Force followed by Successful Authentication (T1110 -> T1078)
    failures_by_ip = defaultdict(int)
    success_by_ip = defaultdict(list)
    for ev in events:
        ip = ev.get("src_ip", "")
        if not ip or ip == "local":
            continue
        etype = ev.get("event_type", "")
        if etype in ("ssh_failure", "win_logon_failure"):
            failures_by_ip[ip] += 1
        elif etype in ("ssh_success", "win_logon_success"):
            success_by_ip[ip].append(ev)

    for ip, fail_count in failures_by_ip.items():
        if fail_count >= 3:
            compromised = len(success_by_ip[ip]) > 0
            incidents.append({
                "incident_id": f"INC-BF-{ip.replace('.', '-')}",
                "title": (
                    f"Brute Force Followed by Successful Logon from {ip}"
                    if compromised else f"High-Volume Authentication Brute Force from {ip}"
                ),
                "severity": "Critical" if compromised else "High",
                "mitre_techniques": ["T1110", "T1078"] if compromised else ["T1110"],
                "src_ip": ip,
                "failed_attempts": fail_count,
                "successful_logons": len(success_by_ip[ip]),
                "recommended_action": (
                    "Immediately revoke active session, reset compromised account credentials, block source IP, and audit post-login commands."
                    if compromised else "Rate-limit or block offending source IP at firewall/SSH perimeter."
                ),
            })

    # 2. Group multi-alert detection events by host or source IP
    by_actor = defaultdict(list)
    for al in alerts:
        key = al.get("src_ip") or al.get("host") or "unknown"
        by_actor[key].append(al)

    sev_rank = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1}
    for actor, group in by_actor.items():
        if len(group) >= 2:
            techniques = sorted({g["mitre_technique"] for g in group})
            severities = [str(g.get("severity", "Low")).title() for g in group]
            top_sev = max(severities, key=lambda s: sev_rank.get(s, 0))
            incidents.append({
                "incident_id": f"INC-CHAIN-{actor.replace('.', '-')}",
                "title": f"Multi-Stage Attack Chain Linked to {actor} ({len(group)} correlated alerts)",
                "severity": top_sev,
                "mitre_techniques": techniques,
                "src_ip": actor,
                "alert_count": len(group),
                "recommended_action": "Escalate to Tier-2 Incident Response; preserve volatile logs/memory and contain affected host.",
            })

    return incidents
