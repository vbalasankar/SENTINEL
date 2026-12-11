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
    cfg = SentinelConfig(max_events_in_memory=50, max_alerts_in_memory=20, max_incidents_in_memory=10)
    st = SentinelStore(cfg)
    t0 = 1700000100.0

    evs = [
        NormalizedEvent(
            event_id=f"ev_{i}",
            timestamp=datetime.fromtimestamp(t0 + i, tz=timezone.utc),
            timestamp_epoch=t0 + i,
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
    assert st.add_events(evs) == 120
    assert st.add_events(evs[:10]) == 0
    assert len(st.get_events(limit=1000)) == 50

    als = [
        StandardAlert(
            alert_id=f"al_{i}",
            timestamp=datetime.fromtimestamp(t0 + i, tz=timezone.utc),
            timestamp_epoch=t0 + i,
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
    assert st.add_alerts(als) == 35
    assert st.add_alerts(als[:5]) == 0
    assert len(st.get_alerts(limit=1000)) == 20

    ef = work_dir / "sample.eve.json"
    recs = [
        {
            "timestamp": "2023-11-14T22:13:34.800000+0000",
            "flow_id": 9001,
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
    ef.write_text("\n".join(json.dumps(r) for r in recs) + "\n", encoding="utf-8")

    pip = SentinelPipeline(config=cfg)
    res = pip.process_eve_file(ef)
    assert res["events_added"] == 16 and res["incidents_active"] >= 1

    incs = pip.store.get_incidents()
    iid = incs[0].incident_id
    upd = pip.store.update_incident(iid, status="investigating", note="Confirmed scan probe from TEST-NET-3.")
    assert upd is not None and upd.status == "investigating" and len(upd.notes) == 1

    jf = work_dir / "incidents_snapshot.jsonl"
    pip.store.export_incidents_jsonl(jf, append=False)
    assert jf.is_file()

    st2 = SentinelStore(cfg)
    assert st2.restore_incidents_jsonl(jf) == len(incs)
    inc2 = st2.get_incident_by_id(iid)
    assert inc2 is not None and inc2.status == "investigating"

    pip.reset()
    sm = pip.store.get_summary()
    assert sm["total_events_ingested"] == 0 and sm["total_alerts"] == 0 and sm["total_incidents"] == 0
    print("Phase 7 Acceptance Test PASSED!")


if __name__ == "__main__":
    run_phase7_verification()
