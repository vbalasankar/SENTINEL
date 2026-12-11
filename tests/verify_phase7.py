"""Phase 7 verification suite: bounded memory, deduplication, JSONL export/restore, and reset."""

from __future__ import annotations

import json
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from sentinel.core.config import SentinelConfig
from sentinel.core.pipeline import SentinelPipeline
from sentinel.core.schemas import NormalizedEvent, StandardAlert
from sentinel.core.store import SentinelStore


def run_phase7_verification(work_dir: Path = Path("/tmp/sentinel_runtime/phase7_test")) -> None:
    work_dir.mkdir(parents=True, exist_ok=True)
    cfg = SentinelConfig(
        max_events_in_memory=50,
        max_alerts_in_memory=20,
        max_incidents_in_memory=10,
    )
    store = SentinelStore(cfg)
    base_ts = 1700000100.0

    # 1. Bounded deque & dedup test for events (insert 120 unique + 10 duplicates into cap=50)
    events = [
        NormalizedEvent(
            event_id=f"ev_{i}",
            timestamp=datetime.fromtimestamp(base_ts + i, tz=timezone.utc),
            timestamp_epoch=base_ts + i,
            event_type="flow",
            src_ip=f"192.168.1.{(i % 5) + 10}",
            src_port=40000 + i,
            dest_ip="198.51.100.10",
            dest_port=443,
            proto="TCP",
            details={"bytes_toserver": 100, "bytes_toclient": 200},
        )
        for i in range(120)
    ]
    added_1 = store.add_events(events)
    added_dup = store.add_events(events[:10])
    assert added_1 == 120
    assert added_dup == 0, "Duplicate events should be skipped!"
    assert len(store.get_events(limit=1000)) == 50, "Event deque must stay bounded at maxlen=50"

    # 2. Bounded deque & dedup test for alerts (insert 35 alerts into cap=20)
    alerts = [
        StandardAlert(
            alert_id=f"al_{i}",
            timestamp=datetime.fromtimestamp(base_ts + i, tz=timezone.utc),
            timestamp_epoch=base_ts + i,
            src_ip="203.0.113.50",
            dest_ip="192.168.1.10",
            dest_port=22 + i,
            proto="TCP",
            detection_method="behavioral",
            category="port_scan",
            signature="Test Alert",
            severity="high",
            raw_severity_score=70.0,
            confidence=0.85,
            description=f"Alert {i}",
        )
        for i in range(35)
    ]
    assert store.add_alerts(alerts) == 35
    assert store.add_alerts(alerts[:5]) == 0, "Duplicate alerts should be skipped!"
    assert len(store.get_alerts(limit=1000)) == 20, "Alert deque must stay bounded at maxlen=20"

    # 3. Pipeline + JSONL export/restore + incident status/notes update
    eve_file = work_dir / "sample.eve.json"
    sample_records = [
        {
            "timestamp": "2023-11-14T22:13:34.800000+0000",
            "flow_id": 9001,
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
            "flow_id": 9100 + i,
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
    eve_file.write_text("\n".join(json.dumps(r) for r in sample_records) + "\n", encoding="utf-8")

    pipeline = SentinelPipeline(config=cfg)
    run_result = pipeline.process_eve_file(eve_file)
    assert run_result["events_added"] == 16
    assert run_result["incidents_active"] >= 1

    incidents = pipeline.store.get_incidents()
    target_id = incidents[0].incident_id
    updated = pipeline.store.update_incident(target_id, status="investigating", note="Confirmed scan probe from TEST-NET-3.")
    assert updated is not None and updated.status == "investigating" and len(updated.notes) == 1

    jsonl_path = work_dir / "incidents_snapshot.jsonl"
    pipeline.store.export_incidents_jsonl(jsonl_path, append=False)
    assert jsonl_path.is_file()

    # Restore into a brand new store and verify state fidelity
    restored_store = SentinelStore(cfg)
    restored_count = restored_store.restore_incidents_jsonl(jsonl_path)
    assert restored_count == len(incidents)
    restored_inc = restored_store.get_incident_by_id(target_id)
    assert restored_inc is not None and restored_inc.status == "investigating"

    # 4. Reset verification
    pipeline.reset()
    summary_after_reset = pipeline.store.get_summary()
    assert summary_after_reset["total_events_ingested"] == 0
    assert summary_after_reset["total_alerts"] == 0
    assert summary_after_reset["total_incidents"] == 0

    print("Phase 7 Acceptance Test PASSED!")


if __name__ == "__main__":
    run_phase7_verification()
