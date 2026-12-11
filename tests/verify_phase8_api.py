from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from fastapi.testclient import TestClient

from sentinel.api.main import create_app
from sentinel.core.config import SentinelConfig
from sentinel.core.pipeline import SentinelPipeline


def run_phase8_verification(work_dir: Path = Path("/tmp/sentinel_runtime/phase8_test")) -> None:
    work_dir.mkdir(parents=True, exist_ok=True)
    cfg = SentinelConfig(project_root=ROOT, runtime_dir=work_dir)
    cfg.ensure_directories()
    pip = SentinelPipeline(config=cfg)

    ef = work_dir / "api_seed.eve.json"
    recs = [
        {
            "timestamp": "2023-11-14T22:13:34.800000+0000",
            "flow_id": 5001,
            "event_type": "alert",
            "src_ip": "203.0.113.50",
            "src_port": 40009,
            "dest_ip": "192.168.1.10",
            "dest_port": 23,
            "proto": "TCP",
            "alert": {"signature_id": 9000003, "signature": "SENTINEL Cleartext Telnet Connection Attempt", "category": "policy-violation", "severity": 2},
        }
    ] + [
        {
            "timestamp": f"2023-11-14T22:13:{35 + (i // 5):02d}.{(i % 5) * 100000:06d}+0000",
            "flow_id": 5100 + i,
            "event_type": "flow",
            "src_ip": "203.0.113.50",
            "src_port": 41000 + i,
            "dest_ip": "192.168.1.10",
            "dest_port": 20 + i,
            "proto": "TCP",
            "flow": {"pkts_toserver": 1, "pkts_toclient": 0, "bytes_toserver": 60, "bytes_toclient": 0},
        }
        for i in range(15)
    ]
    ef.write_text("\n".join(json.dumps(r) for r in recs) + "\n", encoding="utf-8")
    pip.process_eve_file(ef, source_name="api_seed.eve.json")

    cli = TestClient(create_app(config=cfg, pipeline=pip))

    r = cli.get("/api/health")
    assert r.status_code == 200
    hl = r.json()
    assert hl["status"] == "ok" and hl["events_in_memory"] == 16
    assert "not permanently hosted" in hl["runtime_note"].lower()

    r = cli.get("/api/alerts")
    assert r.status_code == 200 and r.json()["count"] >= 2
    aid = r.json()["alerts"][0]["alert_id"]
    assert cli.get(f"/api/alerts/{aid}").status_code == 200
    assert cli.get("/api/alerts/nonexistent_id").status_code == 404

    r = cli.get("/api/incidents")
    assert r.status_code == 200 and r.json()["count"] >= 1
    iid = r.json()["incidents"][0]["incident_id"]
    assert cli.get(f"/api/incidents/{iid}").status_code == 200
    assert cli.get("/api/incidents/INC-DOESNOTEXIST").status_code == 404

    rp = cli.patch(f"/api/incidents/{iid}", json={"status": "investigating", "note": "Triaged via API test."})
    assert rp.status_code == 200 and rp.json()["status"] == "investigating"

    assert cli.get("/api/analytics/summary").json()["total_flows_processed"] == 15
    assert "alerts_by_method" in cli.get("/api/analytics/detections").json()
    assert cli.get("/api/traffic/stats").json()["protocol_distribution"]["TCP"] == 16

    assert cli.post("/api/process-pcap", data={"pcap_name": "../../etc/passwd"}).status_code == 400
    assert cli.post("/api/process-pcap", files={"file": ("bad.txt", b"not a pcap", "text/plain")}).status_code == 400
    assert cli.post("/api/process-pcap").status_code == 400

    sp = Path("/tmp/sentinel_runtime/pcaps/syn_port_scan.pcap")
    if hl["suricata_available"] and sp.is_file():
        with sp.open("rb") as f:
            r = cli.post("/api/process-pcap", files={"file": ("syn_port_scan.pcap", f, "application/vnd.tcpdump.pcap")}, data={"include_behavioral": "true"})
        assert r.status_code == 200 and r.json()["alerts_generated"] >= 2

    with cli.websocket_connect("/ws/alerts") as ws:
        snap = ws.receive_json()
        assert snap["type"] == "snapshot" and len(snap["alerts"]) >= 2
        ws.send_text("ping")
        assert ws.receive_json()["type"] == "pong"

    assert cli.post("/api/reset").status_code == 200
    assert cli.get("/api/alerts").json()["count"] == 0
    print("Phase 8 FastAPI Acceptance Test PASSED!")


if __name__ == "__main__":
    run_phase8_verification()
