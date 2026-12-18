"""Context-aware YAML detection engine mapped to MITRE ATT&CK with false-positive suppression."""
from pathlib import Path
from typing import Any, Dict, List
import yaml


def load_rules(path: Path) -> List[Dict[str, Any]]:
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    return data.get("rules", [])


def _is_benign_context(ev: Dict[str, Any]) -> bool:
    """Suppress common benign host noise without masking real malicious commands."""
    src_type = ev.get("source_type", "")
    msg = str(ev.get("message", "")).lower()
    cmd = str(ev.get("command_line", "")).lower()

    if src_type == "web_access" and ev.get("uri", "").startswith(("/healthz", "/metrics", "/favicon.ico")):
        return True
    if src_type == "linux_journal" and ("kernel: ipv6: mld:" in msg or "networkmanager[" in msg):
        return True
    if src_type == "firewall_log" and any(d in msg for d in ("dst=224.0.0.251", "dst=239.255.255.250", "dst=255.255.255.255")):
        return True
    if src_type == "process_audit" and (cmd.startswith("grep ") or cmd.startswith("rg ") or "pytest" in cmd):
        return True
    return False


def evaluate_events(events: List[Dict[str, Any]], rules_path: Path) -> Dict[str, Any]:
    rules = load_rules(rules_path) if rules_path.exists() else []
    alerts: List[Dict[str, Any]] = []
    suppressed_count = 0

    for ev in events:
        if _is_benign_context(ev):
            ev["_triage_status"] = "SUPPRESSED_NOISE"
            suppressed_count += 1
            continue

        ev_matched = False
        src_type = ev.get("source_type", "")
        for rule in rules:
            allowed_sources = rule.get("source_types", [])
            if allowed_sources and src_type not in allowed_sources:
                continue

            matched = False
            field_name = rule.get("field", "message")
            val = str(ev.get(field_name, "")).lower()

            if "ignore_paths" in rule and src_type == "web_access":
                uri_low = str(ev.get("uri", "")).lower()
                if any(uri_low.startswith(p) for p in rule["ignore_paths"]):
                    continue

            if "patterns" in rule and val:
                if any(pat.lower() in val for pat in rule["patterns"]):
                    matched = True

            if not matched and "require_any_all" in rule and val:
                for token_group in rule["require_any_all"]:
                    if all(tok.lower() in val for tok in token_group):
                        matched = True
                        break

            if not matched and "suspicious_ports" in rule:
                dport = int(ev.get("dest_port") or 0)
                if dport in rule["suspicious_ports"]:
                    matched = True

            if not matched and "event_ids" in rule and ev.get("event_id") is not None:
                try:
                    if int(ev["event_id"]) in rule["event_ids"]:
                        matched = True
                except (TypeError, ValueError):
                    pass

            if matched:
                ev_matched = True
                alerts.append({
                    "rule_id": rule["id"],
                    "title": rule["title"],
                    "severity": rule["severity"],
                    "mitre_tactic": rule["mitre_tactic"],
                    "mitre_technique": rule["mitre_technique"],
                    "kill_chain": rule["kill_chain"],
                    "host": ev.get("host", "unknown"),
                    "user": ev.get("user", "-"),
                    "src_ip": ev.get("src_ip", ""),
                    "source_file": ev.get("source_file", src_type),
                    "line_no": ev.get("line_no", 0),
                    "timestamp": ev.get("timestamp", ""),
                    "evidence": ev.get("command_line") or ev.get("uri") or ev.get("message", ""),
                    "remediation": rule.get("remediation", ""),
                    "verdict": "True Positive / Actionable",
                })
        ev["_triage_status"] = "ALERT" if ev_matched else "OBSERVED"

    return {"alerts": alerts, "suppressed_benign_events": suppressed_count}
