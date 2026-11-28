"""Sigma YAML and YARA signature detection engine mapped to MITRE ATT&CK."""
import re
from pathlib import Path
from typing import Dict, List, Any
import yaml


def load_sigma_rules(path: Path) -> List[Dict[str, Any]]:
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    return data.get("rules", [])


def parse_yara_rules(path: Path) -> List[Dict[str, Any]]:
    """Parse simplified YARA rule blocks into pure-Python matchers (works everywhere without C build deps)."""
    text = path.read_text(encoding="utf-8")
    rules: List[Dict[str, Any]] = []
    for match in re.finditer(r"rule\s+(\w+)\s*\{(.*?)\}", text, re.S):
        name, body = match.group(1), match.group(2)
        meta = dict(re.findall(r'(\w+)\s*=\s*"([^"]*)"', body.split("strings:")[0]))
        strings = re.findall(r'\$\w+\s*=\s*"([^"]+)"(?:\s+(nocase))?', body)
        rules.append({"name": name, "meta": meta, "strings": strings})
    return rules


def evaluate_events(
    events: List[Dict[str, Any]],
    sigma_path: Path,
    yara_path: Path,
) -> List[Dict[str, Any]]:
    alerts: List[Dict[str, Any]] = []
    sigma_rules = load_sigma_rules(sigma_path) if sigma_path.exists() else []
    yara_rules = parse_yara_rules(yara_path) if yara_path.exists() else []

    for ev in events:
        src_type = ev.get("source_type", "")
        msg = str(ev.get("message", ""))

        # Sigma rules
        for rule in sigma_rules:
            if rule.get("source_types") and src_type not in rule["source_types"]:
                continue
            matched = False
            if "match_any" in rule:
                field = rule["match_any"]["field"]
                val = str(ev.get(field, ""))
                if any(pat.lower() in val.lower() for pat in rule["match_any"]["patterns"]):
                    req_all = rule.get("require_all_in_message", [])
                    if all(r.lower() in msg.lower() for r in req_all):
                        matched = True
            if "match_ports" in rule:
                if int(ev.get("dest_port") or 0) in rule["match_ports"]:
                    matched = True

            if matched:
                alerts.append({
                    "rule_id": rule["id"],
                    "engine": "Sigma",
                    "title": rule["title"],
                    "severity": rule["severity"],
                    "mitre_tactic": rule["mitre_tactic"],
                    "mitre_technique": rule["mitre_technique"],
                    "kill_chain": rule["kill_chain"],
                    "host": ev.get("host", "unknown"),
                    "user": ev.get("user", "-"),
                    "src_ip": ev.get("src_ip", ""),
                    "timestamp": ev.get("timestamp", ""),
                    "evidence": ev.get("command_line") or ev.get("uri") or msg,
                    "remediation": rule.get("remediation", ""),
                    "status": "Open",
                })

        # YARA signatures against command_line / raw message
        scan_blob = f"{ev.get('command_line', '')} {msg}"
        for yr in yara_rules:
            hits = []
            for s_val, nocase in yr["strings"]:
                if (s_val.lower() in scan_blob.lower()) if nocase else (s_val in scan_blob):
                    hits.append(s_val)
            if hits:
                alerts.append({
                    "rule_id": f"YARA-{yr['name']}",
                    "engine": "YARA",
                    "title": f"YARA Signature Match: {yr['name']}",
                    "severity": yr["meta"].get("severity", "High"),
                    "mitre_tactic": "Execution",
                    "mitre_technique": yr["meta"].get("mitre", "T1059"),
                    "kill_chain": "Exploitation / Installation",
                    "host": ev.get("host", "unknown"),
                    "user": ev.get("user", "-"),
                    "src_ip": ev.get("src_ip", ""),
                    "timestamp": ev.get("timestamp", ""),
                    "evidence": f"Matched tokens {hits} in: {scan_blob[:220]}",
                    "remediation": yr["meta"].get("description", "Inspect matched artifact and isolate host."),
                    "status": "Open",
                })

    return alerts
