from __future__ import annotations

import json
import shutil
import sys
import time
import tracemalloc
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import numpy as np
import pandas as pd

from sentinel.analytics.correlator import IncidentCorrelator
from sentinel.analytics.ml_pipeline import (
    MLInferenceError,
    predict_flow_records,
    preprocess_cic_dataframe,
    split_train_test_leakage_safe,
    train_random_forest_model,
)
from sentinel.analytics.risk_scoring import calculate_risk_score
from sentinel.core.config import SentinelConfig
from sentinel.core.pipeline import SentinelPipeline
from sentinel.core.schemas import StandardAlert
from sentinel.detection.behavioral import compute_traffic_baseline
from sentinel.detection.suricata_runner import check_suricata_installed, validate_suricata_rules
from sentinel.ingestion.eve_parser import EveProcessor


def _gen_pcaps(pdir: Path) -> Dict[str, Path]:
    from scapy.all import DNS, DNSQR, Ether, IP, TCP, UDP, Raw, wrpcap

    pdir.mkdir(parents=True, exist_ok=True)
    t0 = 1700000000.0
    m1, m2, m3 = "02:00:00:00:01:01", "02:00:00:00:02:02", "02:00:00:00:03:03"

    def ts(pkt, val):
        pkt.time = float(val)
        return pkt

    ben = [
        ts(Ether(src=m1, dst=m2) / IP(src="192.168.1.20", dst="198.51.100.10") / TCP(sport=51000, dport=443, flags="S", seq=1000), t0 + 0.0),
        ts(Ether(src=m2, dst=m1) / IP(src="198.51.100.10", dst="192.168.1.20") / TCP(sport=443, dport=51000, flags="SA", seq=2000, ack=1001), t0 + 0.05),
        ts(Ether(src=m1, dst=m2) / IP(src="192.168.1.20", dst="198.51.100.10") / TCP(sport=51000, dport=443, flags="A", seq=1001, ack=2001), t0 + 0.10),
        ts(Ether(src=m1, dst=m2) / IP(src="192.168.1.20", dst="198.51.100.10") / TCP(sport=51000, dport=443, flags="PA", seq=1001, ack=2001) / Raw(load=b"GET / HTTP/1.1\r\n\r\n"), t0 + 0.30),
        ts(Ether(src=m1, dst=m2) / IP(src="192.168.1.20", dst="192.0.2.53") / UDP(sport=53001, dport=53) / DNS(rd=1, qd=DNSQR(qname="example.org")), t0 + 1.00),
    ]

    pts = [21, 22, 23, 25, 53, 80, 110, 139, 443, 445, 1433, 3306, 3389, 5432, 8080]
    scn = list(ben) + [
        ts(Ether(src=m3, dst=m2) / IP(src="203.0.113.50", dst="192.168.1.10") / TCP(sport=40000 + i, dport=p, flags="S", seq=5000 + i), t0 + 10.0 + i * 0.2)
        for i, p in enumerate(pts)
    ]
    syn = [
        ts(Ether(src=m3, dst=m2) / IP(src="203.0.113.60", dst="192.168.1.10") / TCP(sport=45000 + i, dport=80, flags="S", seq=7000 + i), t0 + 30.0 + i * 0.05)
        for i in range(30)
    ]
    bst = [
        ts(Ether(src=m3, dst=m2) / IP(src="203.0.113.70", dst="192.168.1.10") / TCP(sport=48000 + i, dport=8080, flags="S", seq=9000 + i), t0 + 50.0 + i * 0.05)
        for i in range(35)
    ]
    big = [
        ts(Ether(src=m1, dst=m2) / IP(src=f"192.168.1.{(i % 20) + 10}", dst="198.51.100.10") / TCP(sport=30000 + (i % 10000), dport=443, flags="S", seq=100 + i), t0 + 100.0 + i * 0.01)
        for i in range(1500)
    ]

    raw = {
        "benign_traffic.pcap": ben,
        "syn_port_scan.pcap": scn,
        "repeated_syn.pcap": syn,
        "connection_burst.pcap": bst,
        "empty_capture.pcap": [],
        "large_capture.pcap": big,
    }
    out: Dict[str, Path] = {}
    for k, v in raw.items():
        p = pdir / k
        wrpcap(str(p), v)
        out[k] = p
    return out


def _row(tid: int, nm: str, inp: str, exp: str, act: str, ok: bool, evd: Dict[str, Any]) -> Dict[str, Any]:
    return {"test_id": tid, "name": nm, "input": inp, "expected_behavior": exp, "actual_behavior": act, "result": "PASS" if ok else "FAIL", "evidence": evd}


def run_all_tests() -> Dict[str, Any]:
    wk = Path("/tmp/sentinel_runtime/phase10_e2e")
    if wk.exists():
        shutil.rmtree(wk)
    wk.mkdir(parents=True, exist_ok=True)

    cfg = SentinelConfig(project_root=ROOT, runtime_dir=wk)
    cfg.ensure_directories()

    sver = check_suricata_installed()
    validate_suricata_rules(cfg.rules_file, cfg.suricata_config_path)

    pcaps = _gen_pcaps(cfg.pcaps_dir)
    res_l: List[Dict[str, Any]] = []

    bp = SentinelPipeline(config=cfg)
    bp.process_pcap(pcaps["benign_traffic.pcap"], include_behavioral=False)
    base = compute_traffic_baseline(bp.store.get_events(limit=500), window_seconds=cfg.anomaly_window_seconds)

    tp = fp = tn = fn = 0
    tot_al = tot_in = 0

    # Test 1: Benign traffic
    p1 = SentinelPipeline(config=cfg, baseline=base)
    r1 = p1.process_pcap(pcaps["benign_traffic.pcap"])
    ok1 = r1["alerts_generated"] == 0
    if ok1:
        tn += 1
    else:
        fp += 1
    res_l.append(_row(1, "Benign Traffic", "benign_traffic.pcap (HTTP/HTTPS + DNS)", "0 alerts and 0 incidents", f"{r1['alerts_generated']} alerts, {r1['incidents_active']} incidents", ok1, {"processing_seconds": r1["processing_seconds"]}))

    # Test 2: Simulated port scan
    p2 = SentinelPipeline(config=cfg, baseline=base)
    r2 = p2.process_pcap(pcaps["syn_port_scan.pcap"])
    c2 = {a.category for a in r2["new_alerts"]}
    s2 = {a.signature_id for a in r2["new_alerts"] if a.signature_id}
    ok2 = (9000001 in s2) and ("port_scan" in c2) and ("connection_burst" not in c2)
    tp += 1 if ok2 else 0
    fn += 0 if ok2 else 1
    tot_al += r2["alerts_generated"]
    tot_in += r2["incidents_active"]
    res_l.append(_row(2, "Simulated Port Scan", "syn_port_scan.pcap (15 unique ports @ 0.2s)", "Trigger SID 9000001 and behavioral port_scan (no connection_burst)", f"sids={sorted(s2)}, cats={sorted(c2)}, incidents={r2['incidents_active']}", ok2, {"processing_seconds": r2["processing_seconds"], "top_risk": r2["incidents"][0].risk_score if r2["incidents"] else 0}))

    # Test 3: Repeated SYN
    p3 = SentinelPipeline(config=cfg, baseline=base)
    r3 = p3.process_pcap(pcaps["repeated_syn.pcap"])
    c3 = {a.category for a in r3["new_alerts"]}
    s3 = {a.signature_id for a in r3["new_alerts"] if a.signature_id}
    ok3 = (9000002 in s3) and ("connection_burst" in c3) and ("port_scan" not in c3)
    tp += 1 if ok3 else 0
    fn += 0 if ok3 else 1
    tot_al += r3["alerts_generated"]
    tot_in += r3["incidents_active"]
    res_l.append(_row(3, "Repeated SYN Traffic", "repeated_syn.pcap (30 SYNs to port 80 in 1.45s)", "Trigger SID 9000002 and behavioral connection_burst (no port_scan)", f"sids={sorted(s3)}, cats={sorted(c3)}, incidents={r3['incidents_active']}", ok3, {"processing_seconds": r3["processing_seconds"]}))

    # Test 4: Connection burst
    p4 = SentinelPipeline(config=cfg, baseline=base)
    r4 = p4.process_pcap(pcaps["connection_burst.pcap"])
    c4 = {a.category for a in r4["new_alerts"]}
    s4 = {a.signature_id for a in r4["new_alerts"] if a.signature_id}
    ok4 = (9000004 in s4) and ("connection_burst" in c4) and ("traffic_anomaly" in c4)
    tp += 1 if ok4 else 0
    fn += 0 if ok4 else 1
    tot_al += r4["alerts_generated"]
    tot_in += r4["incidents_active"]
    res_l.append(_row(4, "Connection Burst", "connection_burst.pcap (35 SYNs to port 8080 in 1.7s)", "Trigger SID 9000004, connection_burst, and traffic_anomaly", f"sids={sorted(s4)}, cats={sorted(c4)}, incidents={r4['incidents_active']}", ok4, {"processing_seconds": r4["processing_seconds"]}))

    # Test 5: Failed auth logs
    p5 = SentinelPipeline(config=cfg, baseline=base)
    lns = ["Nov 14 22:10:01 host sshd[10]: Accepted password for alice from 192.168.1.20 port 51000 ssh2"] + [
        f"Nov 14 22:15:{10+i:02d} host sshd[{20+i}]: Failed password for invalid user admin from 203.0.113.80 port {51200+i} ssh2"
        for i in range(6)
    ]
    r5 = p5.process_auth_logs(lns)
    ok5 = r5["alerts_generated"] == 1 and r5["new_alerts"][0].category == "brute_force"
    tp += 1 if ok5 else 0
    fn += 0 if ok5 else 1
    res_l.append(_row(5, "Repeated Failed Logins", "6 failed SSH auth log lines + 1 accepted", "Emit 1 brute_force alert targeting 203.0.113.80", f"alerts={r5['alerts_generated']}, category={r5['new_alerts'][0].category if r5['new_alerts'] else None}", ok5, {"auth_events_parsed": r5["auth_events_parsed"]}))

    # Tests 6-8: Malformed, missing, duplicate EVE JSON
    ef = wk / "edge_tests.eve.json"
    rec0 = {"timestamp": "2023-11-14T22:13:20.000000+0000", "flow_id": 77, "event_type": "flow", "src_ip": "192.168.1.20", "src_port": 51000, "dest_ip": "198.51.100.10", "dest_port": 443, "proto": "TCP"}
    ef.write_text("\n".join(["{broken json", "[1, 2, 3]", json.dumps(rec0), json.dumps(rec0), json.dumps({"src_ip": "999.999.1.1", "dest_port": "bad_port"})]) + "\n", encoding="utf-8")
    proc = EveProcessor(dedup_cache_size=100)
    eevs, est = proc.process_file(ef, deduplicate=True)

    res_l.append(_row(6, "Malformed EVE JSON", "2 malformed lines ({broken json, [1,2,3])", "Skip malformed lines without crashing and count malformed_lines=2", f"malformed_lines={est.malformed_lines}", est.malformed_lines == 2, {"total_lines": est.total_lines}))
    res_l.append(_row(7, "Missing Event Fields & Invalid IP/Port", "missing timestamp/event_type + invalid IP/port", "Normalize safely with warnings and increment invalid counters", f"warnings={eevs[1].warnings if len(eevs) > 1 else []}", len(eevs) == 2 and est.invalid_ip_count == 1 and est.invalid_port_count == 1, {"missing_timestamp_count": est.missing_timestamp_count}))
    res_l.append(_row(8, "Duplicate Events", "2 identical EVE JSON records", "Deduplicate second record (duplicates_skipped=1)", f"duplicates_skipped={est.duplicates_skipped}, valid_events={est.valid_events}", est.duplicates_skipped == 1 and est.valid_events == 2, {}))

    # Test 9: Related alerts grouping
    dt0 = datetime.fromtimestamp(1700000000.0, tz=timezone.utc)
    rals = [
        StandardAlert(alert_id="rel_sig", timestamp=dt0, timestamp_epoch=1700000000.0, src_ip="203.0.113.50", dest_ip="192.168.1.10", dest_port=22, proto="TCP", detection_method="signature", category="attempted-recon", signature="Sig Scan", signature_id=9000001, severity="medium", raw_severity_score=55.0, confidence=0.85, description="sig"),
        StandardAlert(alert_id="rel_beh", timestamp=dt0, timestamp_epoch=1700000002.0, src_ip="203.0.113.50", dest_ip="192.168.1.10", proto="TCP", detection_method="behavioral", category="port_scan", signature="Beh Scan", severity="high", raw_severity_score=70.0, confidence=0.80, description="beh"),
    ]
    grp = IncidentCorrelator(config=cfg, evaluated_methods={"signature", "behavioral"}).correlate(rals)
    ok9 = len(grp) == 1 and len(grp[0].related_alert_ids) == 2 and grp[0].detection_methods == ["behavioral", "signature"]
    res_l.append(_row(9, "Multiple Related Alerts", "1 signature + 1 behavioral alert for same scan", "Group into 1 deduplicated incident containing both alert IDs", f"incidents={len(grp)}, alert_ids={grp[0].related_alert_ids if grp else []}", ok9, {"risk_score": grp[0].risk_score if grp else 0}))

    # Test 10: Empty PCAP
    p10 = SentinelPipeline(config=cfg, baseline=base)
    r10 = p10.process_pcap(pcaps["empty_capture.pcap"])
    ok10 = r10["events_added"] == 0 and r10["alerts_generated"] == 0
    res_l.append(_row(10, "Empty PCAP", "empty_capture.pcap (0 packets)", "Complete cleanly with 0 events and 0 alerts", f"events_added={r10['events_added']}, alerts={r10['alerts_generated']}", ok10, {}))

    # Test 11: Large PCAP
    tracemalloc.start()
    p11 = SentinelPipeline(config=cfg, baseline=base)
    t_s = time.perf_counter()
    r11 = p11.process_pcap(pcaps["large_capture.pcap"])
    dt11 = round(time.perf_counter() - t_s, 4)
    _, pk = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    mb11 = round(pk / (1024 * 1024), 2)
    ok11 = r11["events_added"] > 0 and len(p11.store.get_events(limit=20000)) <= cfg.max_events_in_memory
    res_l.append(_row(11, "Large PCAP Processing", "large_capture.pcap (1,500 packets)", "Process cleanly within bounded memory and measure runtime + peak MB", f"events_added={r11['events_added']}, elapsed={dt11}s, peak_mem={mb11} MB", ok11, {"elapsed_seconds": dt11, "peak_memory_mb": mb11}))

    # Test 12: ML inference with invalid features
    rng = np.random.default_rng(42)
    df = pd.DataFrame({
        "flow_duration": np.concatenate([rng.normal(200000, 30000, 120), rng.normal(1500, 300, 60)]),
        "total_fwd_packets": np.concatenate([rng.normal(8, 2, 120), rng.normal(1, 0.2, 60)]),
        "flow_bytes_per_s": np.concatenate([rng.normal(10000, 2000, 120), rng.normal(45000, 5000, 60)]),
        "label": (["BENIGN"] * 120) + (["PortScan"] * 60),
    })
    X, y, cdays, _ = preprocess_cic_dataframe(df)
    X_tr, X_te, y_tr, y_te, _ = split_train_test_leakage_safe(X, y, capture_days=cdays)
    rf, le = train_random_forest_model(X_tr, y_tr, n_estimators=20, max_depth=8)
    bnd = {"model": rf, "label_encoder": le, "feature_names": list(X_tr.columns), "benign_label": "BENIGN"}

    bad1 = bad2 = False
    try:
        predict_flow_records(bnd, [{"flow_duration": 100.0}], strict=True)
    except MLInferenceError:
        bad1 = True
    try:
        predict_flow_records(bnd, [{"flow_duration": "bad", "total_fwd_packets": 1, "flow_bytes_per_s": 50}], strict=True)
    except MLInferenceError:
        bad2 = True
    ok_ml = predict_flow_records(bnd, X_te.iloc[:1], strict=True)
    ok12 = bad1 and bad2 and len(ok_ml) == 1
    res_l.append(_row(12, "Model Inference with Invalid Features", "Missing columns & string feature under strict=True", "Raise MLInferenceError on invalid inputs; succeed on valid input", f"rejected_missing={bad1}, rejected_non_numeric={bad2}, valid_pred={ok_ml[0]['predicted_label']}", ok12, {"sample_valid_prediction": ok_ml[0]}))

    # Ablation A/B/C
    pa = SentinelPipeline(config=cfg, baseline=base, evaluated_methods={"signature"})
    ra = pa.process_pcap(pcaps["syn_port_scan.pcap"], include_signature=True, include_behavioral=False)

    pb = SentinelPipeline(config=cfg, baseline=base, evaluated_methods={"signature", "behavioral"})
    rb_res = pb.process_pcap(pcaps["syn_port_scan.pcap"], include_signature=True, include_behavioral=True)

    sc_als = [a for a in rb_res["new_alerts"] if a.category in {"Attempted Information Leak", "port_scan"}]
    ml_p = predict_flow_records(bnd, X_te[y_te == "PortScan"].iloc[:1], strict=True)[0]
    rb_c = calculate_risk_score(sc_als, evaluated_methods={"signature", "behavioral", "ml"}, ml_evidence_score=ml_p["ml_evidence_score"], config=cfg)

    abl = {
        "research_question": "Can combining signature-based detection, behavioral analytics and machine learning improve the prioritization and interpretation of suspicious network activity compared with relying on signature alerts alone?",
        "scenario": "syn_port_scan.pcap (with separate CIC-schema PortScan ML evidence for Config C)",
        "config_A_signature_only": {
            "alerts_generated": ra["alerts_generated"],
            "incidents": len(ra["incidents"]),
            "top_incident_risk_score": ra["incidents"][0].risk_score if ra["incidents"] else 0.0,
            "top_incident_severity": ra["incidents"][0].severity if ra["incidents"] else "none",
            "missing_signals": ra["incidents"][0].risk_breakdown.missing_signals if ra["incidents"] else [],
        },
        "config_B_signature_plus_behavioral": {
            "alerts_generated": rb_res["alerts_generated"],
            "incidents": len(rb_res["incidents"]),
            "top_incident_risk_score": rb_res["incidents"][0].risk_score if rb_res["incidents"] else 0.0,
            "top_incident_severity": rb_res["incidents"][0].severity if rb_res["incidents"] else "none",
            "missing_signals": rb_res["incidents"][0].risk_breakdown.missing_signals if rb_res["incidents"] else [],
        },
        "config_C_sig_beh_ml_assisted": {
            "ml_evidence_score": ml_p["ml_evidence_score"],
            "risk_score": rb_c.final_risk_score,
            "severity": rb_c.severity,
            "signal_coverage": rb_c.signal_coverage,
            "missing_signals": rb_c.missing_signals,
            "note": "Config C combines CIC-schema ML evidence separately rather than running CIC model on raw EVE JSON.",
        },
    }

    prec = round(tp / (tp + fp), 4) if (tp + fp) > 0 else 0.0
    rec = round(tp / (tp + fn), 4) if (tp + fn) > 0 else 0.0
    comp = round(tot_al / tot_in, 2) if tot_in > 0 else 0.0

    sm_out = {
        "executed_at_utc": datetime.now(timezone.utc).isoformat(),
        "suricata_version": sver,
        "tests_passed": sum(1 for t in res_l if t["result"] == "PASS"),
        "tests_total": len(res_l),
        "metrics": {
            "controlled_scenario_precision": prec,
            "controlled_scenario_recall": rec,
            "controlled_false_positives": fp,
            "large_pcap_processing_seconds": dt11,
            "large_pcap_peak_memory_mb": mb11,
            "alert_to_incident_compression_ratio": comp,
        },
        "tests": res_l,
    }

    rdir = ROOT / "reports"
    rdir.mkdir(parents=True, exist_ok=True)
    (rdir / "test_results.json").write_text(json.dumps(sm_out, indent=2), encoding="utf-8")
    (rdir / "ablation_comparison.json").write_text(json.dumps(abl, indent=2), encoding="utf-8")

    print(f"Acceptance Tests Passed: {sm_out['tests_passed']} / {sm_out['tests_total']}")
    print(f"Summary Metrics: {json.dumps(sm_out['metrics'], indent=2)}")
    print(f"Ablation Comparison: {json.dumps(abl, indent=2)}")
    assert sm_out["tests_passed"] == sm_out["tests_total"], "One or more acceptance tests failed!"
    return sm_out


if __name__ == "__main__":
    run_all_tests()
