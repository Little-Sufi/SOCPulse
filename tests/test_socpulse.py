import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from http.server import ThreadingHTTPServer
import json
import threading
import urllib.request

from main import make_web_handler, run_triage
from socpulse.detector import evaluate_events
from socpulse.parsers import parse_linux_logs, parse_web_access, parse_windows_events, to_splunk_cim


def test_parsers_and_splunk_cim():
    auth = parse_linux_logs((ROOT / "samples" / "linux_auth.log").read_text(encoding="utf-8"), source_type="linux_auth")
    win = parse_windows_events((ROOT / "samples" / "windows_events.jsonl").read_text(encoding="utf-8"))
    web = parse_web_access((ROOT / "samples" / "web_access.log").read_text(encoding="utf-8"))
    assert len(auth) == 8
    assert len(win) == 6
    assert len(web) == 4
    cim = to_splunk_cim(auth + win + web)
    assert len(cim) == 18
    assert all("sourcetype" in item and "event" in item for item in cim)


def test_benign_noise_suppressed_with_zero_false_positives():
    benign_journal = """Nov 28 20:03:33 kali NetworkManager[805]: <info> supplicant management interface state
Nov 28 20:03:38 kali kernel: IPv6: MLD: clamping QRV from 1 to 2!
Nov 28 20:03:45 kali sudo: amkc : TTY=pts/0 ; PWD=/home/amkc ; USER=root ; COMMAND=/usr/bin/apt update
"""
    benign_web = '10.0.2.15 - - [28/Nov/2026:10:16:00 +0000] "GET /healthz HTTP/1.1" 200 15 "-" "kube-probe/1.29"\n'
    events = parse_linux_logs(benign_journal, source_type="linux_journal") + parse_web_access(benign_web)
    det = evaluate_events(events, ROOT / "rules" / "detection_rules.yaml")
    assert det["alerts"] == []
    assert det["suppressed_benign_events"] == 3


def test_live_host_telemetry_dynamic_and_clean(tmp_path):
    summary = run_triage(live_host=True, live_limit=200, output_dir=tmp_path)
    assert summary["mode"] == "live_host"
    assert summary["events"] > 0
    assert summary["alerts"] == 0
    assert len(summary["recent_events"]) > 0
    assert len(summary["processes"]) > 0
    assert summary["collected_at"]
    assert (tmp_path / "splunk_cim_events.json").exists()
    assert (tmp_path / "socpulse_incident_report.html").exists()


def test_attack_detection_correlation_and_iocs(tmp_path):
    summary = run_triage(
        ROOT / "samples" / "linux_auth.log",
        ROOT / "samples" / "windows_events.jsonl",
        ROOT / "samples" / "web_access.log",
        output_dir=tmp_path,
    )
    assert summary["events"] == 18
    assert summary["suppressed_benign_events"] == 1
    assert summary["alerts"] == 6
    assert summary["incidents"] >= 4
    assert "185.220.101.45" in summary["iocs"]["external_ips"]
    assert "203.0.113.99" in summary["iocs"]["external_ips"]
    assert "198.51.100.22" in summary["iocs"]["external_ips"]
    assert "10.0.2.15" in summary["iocs"]["internal_ips"]


def test_realtime_web_ui_live_and_custom_post(tmp_path):
    handler = make_web_handler(
        ROOT / "samples" / "linux_auth.log",
        ROOT / "samples" / "windows_events.jsonl",
        ROOT / "samples" / "web_access.log",
        default_live=True,
        default_limit=120,
        output_dir=tmp_path,
    )
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    port = server.server_address[1]
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/") as resp:
            assert resp.status == 200
            html_body = resp.read().decode("utf-8")
            assert "SOCPulse — Real-Time Local Security Operations Workbench" in html_body
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/live?mode=live&limit=100") as resp:
            assert resp.status == 200
            live_payload = json.loads(resp.read().decode("utf-8"))
            assert live_payload["mode"] == "live_host"
            assert len(live_payload["recent_events"]) > 0
            assert len(live_payload["processes"]) > 0
        attack_raw = (
            "Nov 28 20:41:01 kali sshd[1]: Failed password for root from 198.51.100.88 port 50001 ssh2\n"
            "Nov 28 20:41:02 kali sshd[2]: Failed password for root from 198.51.100.88 port 50002 ssh2\n"
            "Nov 28 20:41:03 kali sshd[3]: Failed password for root from 198.51.100.88 port 50003 ssh2\n"
            "Nov 28 20:41:05 kali sshd[4]: Accepted password for admin from 198.51.100.88 port 50004 ssh2\n"
        ).encode("utf-8")
        req = urllib.request.Request(f"http://127.0.0.1:{port}/api/analyze", data=attack_raw, method="POST")
        with urllib.request.urlopen(req) as resp:
            assert resp.status == 200
            post_payload = json.loads(resp.read().decode("utf-8"))
            assert post_payload["mode"] == "custom_input"
            assert post_payload["incidents"] >= 1
            assert "198.51.100.88" in post_payload["iocs"]["external_ips"]
    finally:
        server.shutdown()
        server.server_close()
