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
from socpulse.folder_monitor import FolderMonitor
from socpulse.memory_db import SOCMemoryStore
from socpulse.parsers import (
    parse_auto_log_text,
    parse_linux_logs,
    parse_web_access,
    parse_windows_events,
    to_splunk_cim,
)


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


def test_zero_hallucination_on_tricky_benign_logs(tmp_path):
    """Ensure benign commands and single normal errors NEVER trigger hallucinated alerts."""
    tricky_benign = (
        "Nov 28 20:03:33 kali NetworkManager[805]: <info> supplicant management interface state\n"
        "Nov 28 20:03:38 kali kernel: IPv6: MLD: clamping QRV from 1 to 2!\n"
        "Nov 28 20:03:45 kali sudo: amkc : TTY=pts/0 ; PWD=/home/amkc ; USER=root ; COMMAND=/usr/bin/apt update\n"
        "Nov 28 20:04:01 kali echo: normal application startup echo_service initialized cleanly\n"
        "Nov 28 20:04:10 kali sshd[5001]: Failed password for amkc from 192.168.1.25 port 44122 ssh2\n"
        "Nov 28 20:04:12 kali sshd[5002]: Accepted password for amkc from 192.168.1.25 port 44123 ssh2\n"
        '10.0.2.15 - - [28/Nov/2026:10:16:00 +0000] "GET /healthz HTTP/1.1" 200 15 "-" "kube-probe/1.29"\n'
        '10.0.2.15 - - [28/Nov/2026:10:16:02 +0000] "GET /favicon.ico HTTP/1.1" 404 0 "-" "Mozilla/5.0"\n'
    )
    summary = run_triage(
        uploaded_files=[("benign_mix.log", tricky_benign)],
        output_dir=tmp_path,
        memory=SOCMemoryStore(tmp_path / "mem.db"),
    )
    assert summary["events"] == 8
    assert summary["suppressed_benign_events"] >= 3
    assert summary["alerts"] == 0, f"False positive triggered: {summary['alerts_detail']}"
    assert summary["incidents"] == 0


def test_folder_monitor_incremental_memory_and_accuracy(tmp_path):
    """Verify FolderMonitor tracks byte offsets via SQLite, scans new lines only once, and detects real anomalies accurately."""
    watch_dir = tmp_path / "watched_logs"
    watch_dir.mkdir()
    auth_f = watch_dir / "auth.log"
    fw_f = watch_dir / "ufw.log"

    auth_f.write_text(
        "Nov 28 21:00:01 host sshd[101]: Accepted publickey for ops from 10.0.0.5 port 50000 ssh2\n",
        encoding="utf-8",
    )
    fw_f.write_text(
        "".join(
            f"Nov 28 21:01:0{i} host kernel: [UFW BLOCK] IN=eth0 SRC=203.0.113.77 DST=10.0.0.10 PROTO=TCP DPT={8000+i}\n"
            for i in range(11)
        ),
        encoding="utf-8",
    )

    mem = SOCMemoryStore(tmp_path / "memory.db")
    mon = FolderMonitor(
        watch_dir,
        mem,
        lambda fp, txt, sl: run_triage(uploaded_files=[(str(fp), txt)], output_dir=tmp_path / "out", memory=mem, start_line=sl),
    )

    # First scan: firewall port-scan burst detected (ANOM-NET-02), auth.log is clean
    s1 = mon.scan_once()
    assert s1["files_monitored"] == 2
    assert s1["new_events_this_cycle"] == 12
    assert s1["new_alerts_this_cycle"] == 1
    assert s1["recent_anomalies"][0]["rule_id"] == "ANOM-NET-02"
    assert s1["recent_anomalies"][0]["src_ip"] == "203.0.113.77"

    # Re-scan without changes: must report 0 new events and 0 duplicate alerts!
    s2 = mon.scan_once()
    assert s2["new_events_this_cycle"] == 0
    assert s2["new_alerts_this_cycle"] == 0

    # Append 5 failed SSH logins + audit clearing command -> must catch exact new line numbers
    with auth_f.open("a", encoding="utf-8") as fh:
        for j in range(5):
            fh.write(f"Nov 28 21:02:0{j} host sshd[20{j}]: Failed password for root from 198.51.100.44 port 6000{j} ssh2\n")
        fh.write("Nov 28 21:02:10 host sudo: attacker : TTY=pts/1 ; PWD=/tmp ; USER=root ; COMMAND=/bin/sh -c 'rm -rf /var/log/auth.log'\n")

    s3 = mon.scan_once()
    assert s3["new_events_this_cycle"] == 6
    rule_ids = {a["rule_id"] for a in s3["recent_anomalies"]}
    assert "ANOM-AUTH-01" in rule_ids
    assert "SP-1006" in rule_ids


def test_live_host_telemetry_dynamic_and_clean(tmp_path):
    summary = run_triage(
        live_host=True,
        live_limit=200,
        output_dir=tmp_path,
        memory=SOCMemoryStore(tmp_path / "live_mem.db"),
    )
    assert summary["mode"] == "live_host"
    assert summary["events"] > 0
    assert summary["alerts"] == 0
    assert len(summary["recent_events"]) > 0
    assert len(summary["processes"]) > 0


def test_web_ui_upload_and_folder_watch_endpoints(tmp_path):
    watch_dir = tmp_path / "watch"
    watch_dir.mkdir()
    (watch_dir / "win.jsonl").write_text(
        '{"timestamp":"2026-11-28T21:10:00Z","host":"WS01","user":"sec","event_id":1102,"command_line":"wevtutil cl Security"}\n',
        encoding="utf-8",
    )

    handler = make_web_handler(
        ROOT / "samples" / "linux_auth.log",
        ROOT / "samples" / "windows_events.jsonl",
        ROOT / "samples" / "web_access.log",
        default_live=True,
        default_limit=100,
        output_dir=tmp_path / "out",
        watch_dir=watch_dir,
    )
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    port = server.server_address[1]
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    try:
        # Test multi-file /api/upload endpoint
        upload_payload = json.dumps({
            "files": [
                {
                    "name": "web_probe.log",
                    "content": '198.51.100.99 - - [28/Nov/2026:21:15:00 +0000] "GET /search?q=1+union+select+1 HTTP/1.1" 200 100 "-" "sqlmap/1.8"\n',
                }
            ]
        }).encode("utf-8")
        req = urllib.request.Request(
            f"http://127.0.0.1:{port}/api/upload",
            data=upload_payload,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req) as resp:
            up = json.loads(resp.read().decode("utf-8"))
            assert up["mode"] == "uploaded_files"
            assert up["alerts"] >= 1
            assert up["alerts_detail"][0]["rule_id"] == "SP-1004"
            assert up["alerts_detail"][0]["source_file"] == "web_probe.log"
            assert up["alerts_detail"][0]["line_no"] == 1

        # Test /api/memory endpoint
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/memory") as resp:
            mem_data = json.loads(resp.read().decode("utf-8"))
            assert mem_data["stored_alerts"] >= 2
    finally:
        server.shutdown()
        server.server_close()


def test_html_report_escaping_and_ai_assistant(tmp_path):
    from socpulse.ai_assistant import analyze_soc_triage_with_ai
    from socpulse.reporter import generate_html_report

    xss_log = '198.51.100.77 - - [28/Nov/2026:10:15:01 +0000] "GET /?q=<script>alert(1)</script> HTTP/1.1" 200 100 "-" "curl/8.5"\n'
    summary = run_triage(
        uploaded_files=[("xss_probe.log", xss_log)],
        output_dir=tmp_path,
        memory=SOCMemoryStore(tmp_path / "xss_mem.db"),
    )
    html_text = Path(summary["reports"]["html"]).read_text(encoding="utf-8")
    assert "<script>alert(1)</script>" not in html_text

    crafted_html = generate_html_report(
        [],
        [{"severity": "High", "rule_id": "TEST-1", "title": "<script>alert(1)</script>", "mitre_technique": "T1190", "src_ip": "1.2.3.4", "verdict": "Actionable"}],
        [],
        {"external_ips": ["1.2.3.4"]},
    )
    assert "<script>alert(1)</script>" not in crafted_html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in crafted_html

    ai_res = analyze_soc_triage_with_ai(summary, "Summarize detected alerts and suggest Splunk query.")
    assert ai_res.get("analysis") and len(ai_res["analysis"]) > 10
