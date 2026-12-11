"""Phase 8 verification suite for FastAPI endpoints and WebSocket alerts."""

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
    cfg = SentinelConfig(runtime_dir=work_dir)
    cfg.ensure_directories()
    pipeline = SentinelPipeline(config=cfg)

    # Seed pipeline via EVE JSON fixture so API tests work with or without live Suricata PCAP
    eve_file = work_dir / "api_seed.eve.json"
    seed_records = [
        {
            "timestamp": "2023-11-14T22:13:34.800000+0000",
            "flow_id": 5001,
            "event_type": "alert",
            "src_ip": "203.0.113.50",
            "src_port": 40009,
            "dest_ip": "192.168.1.10",
            "dest_port": 23,
            "proto": "TCP",
            "alert": {
                "signature_id": 9000003,
                "signature": "SENTINEL Cleartext Telnet Connection Attempt",
                "category": "policy-violation",
                "severity": 2,
            },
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
    eve_file.write_text("\n".join(json.dumps(r) for r in seed_records) + "\n", encoding="utf-8")
    pipeline.process_eve_file(eve_file, source_name="api_seed.eve.json")

    app = create_app(config=cfg, pipeline=pipeline)
    client = TestClient(app)

    # 1. GET /api/health
    r_health = client.get("/api/health")
    assert r_health.status_code == 200
    health_data = r_health.json()
    assert health_data["status"] == "ok"
    assert health_data["events_in_memory"] == 16
    assert "not permanently hosted" in health_data["runtime_note"].lower()

    # 2. GET /api/alerts & GET /api/alerts/{id}
    r_alerts = client.get("/api/alerts")
    assert r_alerts.status_code == 200
    alerts_data = r_alerts.json()
    assert alerts_data["count"] >= 2
    first_alert_id = alerts_data["alerts"][0]["alert_id"]

    r_alert_one = client.get(f"/api/alerts/{first_alert_id}")
    assert r_alert_one.status_code == 200
    assert r_alert_one.json()["alert_id"] == first_alert_id
    assert client.get("/api/alerts/nonexistent_id").status_code == 404

    # 3. GET /api/incidents & GET /api/incidents/{id} & PATCH /api/incidents/{id}
    r_inc = client.get("/api/incidents")
    assert r_inc.status_code == 200
    inc_data = r_inc.json()
    assert inc_data["count"] >= 1
    first_inc_id = inc_data["incidents"][0]["incident_id"]

    assert client.get(f"/api/incidents/{first_inc_id}").status_code == 200
    assert client.get("/api/incidents/INC-DOESNOTEXIST").status_code == 404

    r_patch = client.patch(
        f"/api/incidents/{first_inc_id}",
        json={"status": "investigating", "note": "Triaged via API test."},
    )
    assert r_patch.status_code == 200
    assert r_patch.json()["status"] == "investigating"
    assert "Triaged via API test." in r_patch.json()["notes"]

    # 4. Analytics & Traffic Stats
    r_sum = client.get("/api/analytics/summary")
    assert r_sum.status_code == 200
    assert r_sum.json()["total_flows_processed"] == 15

    r_det = client.get("/api/analytics/detections")
    assert r_det.status_code == 200
    assert "alerts_by_method" in r_det.json()

    r_traf = client.get("/api/traffic/stats")
    assert r_traf.status_code == 200
    assert r_traf.json()["protocol_distribution"]["TCP"] == 16

    # 5. POST /api/process-pcap validation guards (path traversal, bad extension, empty payload)
    assert client.post("/api/process-pcap", data={"pcap_name": "../../etc/passwd"}).status_code == 400
    assert client.post(
        "/api/process-pcap",
        files={"file": ("bad.txt", b"not a pcap", "text/plain")},
    ).status_code == 400
    assert client.post("/api/process-pcap").status_code == 400

    # If Phase 2 generated syn_port_scan.pcap and Suricata is available, test live /api/process-pcap
    sample_pcap = Path("/tmp/sentinel_runtime/pcaps/syn_port_scan.pcap")
    if health_data["suricata_available"] and sample_pcap.is_file():
        with sample_pcap.open("rb") as f:
            r_proc = client.post(
                "/api/process-pcap",
                files={"file": ("syn_port_scan.pcap", f, "application/vnd.tcpdump.pcap")},
                data={"include_behavioral": "true"},
            )
        assert r_proc.status_code == 200, r_proc.text
        assert r_proc.json()["alerts_generated"] >= 2

    # 6. WebSocket /ws/alerts
    with client.websocket_connect("/ws/alerts") as ws:
        snapshot = ws.receive_json()
        assert snapshot["type"] == "snapshot"
        assert len(snapshot["alerts"]) >= 2
        ws.send_text("ping")
        pong = ws.receive_json()
        assert pong["type"] == "pong"

    # 7. POST /api/reset
    r_reset = client.post("/api/reset")
    assert r_reset.status_code == 200
    assert client.get("/api/alerts").json()["count"] == 0

    print("Phase 8 FastAPI Acceptance Test PASSED!")


if __name__ == "__main__":
    run_phase8_verification()
