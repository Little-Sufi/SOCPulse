import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from main import run_triage
from socpulse.correlator import correlate_incidents
from socpulse.detector import evaluate_events
from socpulse.ioc import extract_iocs
from socpulse.parsers import parse_linux_auth, parse_web_access, parse_windows_sysmon, to_splunk_cim


def test_parsers_and_splunk_cim():
    auth = parse_linux_auth((ROOT / "samples" / "linux_auth.log").read_text(encoding="utf-8"))
    sysmon = parse_windows_sysmon((ROOT / "samples" / "windows_sysmon.jsonl").read_text(encoding="utf-8"))
    web = parse_web_access((ROOT / "samples" / "web_access.log").read_text(encoding="utf-8"))
    assert len(auth) == 8
    assert len(sysmon) == 6
    assert len(web) == 4
    cim = to_splunk_cim(auth + sysmon + web)
    assert len(cim) == 18
    assert all("sourcetype" in item and "event" in item for item in cim)


def test_sigma_yara_detection_and_mitre_mapping():
    events = (
        parse_linux_auth((ROOT / "samples" / "linux_auth.log").read_text(encoding="utf-8"))
        + parse_windows_sysmon((ROOT / "samples" / "windows_sysmon.jsonl").read_text(encoding="utf-8"))
        + parse_web_access((ROOT / "samples" / "web_access.log").read_text(encoding="utf-8"))
    )
    alerts = evaluate_events(
        events,
        ROOT / "rules" / "sigma" / "soc_rules.yaml",
        ROOT / "rules" / "yara" / "payload_signatures.yar",
    )
    engines = {a["engine"] for a in alerts}
    techniques = {a["mitre_technique"] for a in alerts}
    assert "Sigma" in engines
    assert "YARA" in engines
    assert {"T1059.001", "T1059.004", "T1190", "T1571"}.issubset(techniques)


def test_incident_correlation_and_iocs():
    events = (
        parse_linux_auth((ROOT / "samples" / "linux_auth.log").read_text(encoding="utf-8"))
        + parse_windows_sysmon((ROOT / "samples" / "windows_sysmon.jsonl").read_text(encoding="utf-8"))
        + parse_web_access((ROOT / "samples" / "web_access.log").read_text(encoding="utf-8"))
    )
    alerts = evaluate_events(
        events,
        ROOT / "rules" / "sigma" / "soc_rules.yaml",
        ROOT / "rules" / "yara" / "payload_signatures.yar",
    )
    incidents = correlate_incidents(events, alerts)
    iocs = extract_iocs(events)
    assert any(inc.get("src_ip") == "185.220.101.45" and inc["severity"] == "Critical" for inc in incidents)
    assert "185.220.101.45" in iocs["external_ips"]
    assert "203.0.113.99" in iocs["external_ips"]
    assert "198.51.100.22" in iocs["external_ips"]


def test_end_to_end_cli_triage_and_reports(tmp_path):
    summary = run_triage(
        ROOT / "samples" / "linux_auth.log",
        ROOT / "samples" / "windows_sysmon.jsonl",
        ROOT / "samples" / "web_access.log",
        output_dir=tmp_path,
    )
    assert summary["events"] == 18
    assert summary["alerts"] >= 7
    assert summary["incidents"] >= 4
    assert (tmp_path / "socpulse_incident_report.html").exists()
    assert (tmp_path / "socpulse_incident_report.md").exists()
    assert (tmp_path / "splunk_cim_events.json").exists()
    assert (tmp_path / "iocs.json").exists()
