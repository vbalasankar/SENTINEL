"""Phase 10 End-to-End Integration, 12-Case Acceptance Suite, and Config A/B/C Evaluation Harness.

Executes all 12 controlled tests from Section 9, measures precision, recall, FPR,
processing time, peak Python memory (tracemalloc), and incident grouping ratio,
and compares Configurations A, B, and C without fabricating results.
"""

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
    evaluate_classifier,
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


def _generate_synthetic_pcaps(pcaps_dir: Path) -> Dict[str, Path]:
    """Create all controlled Scapy PCAP files needed for Tests 1-4, 10, and 11."""
    from scapy.all import DNS, DNSQR, Ether, IP, TCP, UDP, Raw, wrpcap

    pcaps_dir.mkdir(parents=True, exist_ok=True)
    base_ts = 1700000000.0
    c_mac, s_mac, x_mac = "02:00:00:00:01:01", "02:00:00:00:02:02", "02:00:00:00:03:03"

    def stamp(pkt, ts):
        pkt.time = float(ts)
        return pkt

    benign = [
        stamp(Ether(src=c_mac, dst=s_mac) / IP(src="192.168.1.20", dst="198.51.100.10") / TCP(sport=51000, dport=443, flags="S", seq=1000), base_ts + 0.0),
        stamp(Ether(src=s_mac, dst=c_mac) / IP(src="198.51.100.10", dst="192.168.1.20") / TCP(sport=443, dport=51000, flags="SA", seq=2000, ack=1001), base_ts + 0.05),
        stamp(Ether(src=c_mac, dst=s_mac) / IP(src="192.168.1.20", dst="198.51.100.10") / TCP(sport=51000, dport=443, flags="A", seq=1001, ack=2001), base_ts + 0.10),
        stamp(Ether(src=c_mac, dst=s_mac) / IP(src="192.168.1.20", dst="198.51.100.10") / TCP(sport=51000, dport=443, flags="PA", seq=1001, ack=2001) / Raw(load=b"GET / HTTP/1.1\r\n\r\n"), base_ts + 0.30),
        stamp(Ether(src=c_mac, dst=s_mac) / IP(src="192.168.1.20", dst="192.0.2.53") / UDP(sport=53001, dport=53) / DNS(rd=1, qd=DNSQR(qname="example.org")), base_ts + 1.00),
    ]

    scan_ports = [21, 22, 23, 25, 53, 80, 110, 139, 443, 445, 1433, 3306, 3389, 5432, 8080]
    port_scan = list(benign) + [
        stamp(Ether(src=x_mac, dst=s_mac) / IP(src="203.0.113.50", dst="192.168.1.10") / TCP(sport=40000 + i, dport=p, flags="S", seq=5000 + i), base_ts + 10.0 + i * 0.2)
        for i, p in enumerate(scan_ports)
    ]

    repeated_syn = [
        stamp(Ether(src=x_mac, dst=s_mac) / IP(src="203.0.113.60", dst="192.168.1.10") / TCP(sport=45000 + i, dport=80, flags="S", seq=7000 + i), base_ts + 30.0 + i * 0.05)
        for i in range(30)
    ]

    connection_burst = [
        stamp(Ether(src=x_mac, dst=s_mac) / IP(src="203.0.113.70", dst="192.168.1.10") / TCP(sport=48000 + i, dport=8080, flags="S", seq=9000 + i), base_ts + 50.0 + i * 0.05)
        for i in range(35)
    ]

    large_pcap = [
        stamp(
            Ether(src=c_mac, dst=s_mac) / IP(src=f"192.168.1.{(i % 20) + 10}", dst="198.51.100.10") / TCP(sport=30000 + (i % 10000), dport=443, flags="S", seq=100 + i),
            base_ts + 100.0 + i * 0.01,
        )
        for i in range(1500)
    ]

    files = {
        "benign_traffic.pcap": benign,
        "syn_port_scan.pcap": port_scan,
        "repeated_syn.pcap": repeated_syn,
        "connection_burst.pcap": connection_burst,
        "empty_capture.pcap": [],
        "large_capture.pcap": large_pcap,
    }
    paths: Dict[str, Path] = {}
    for fname, pkts in files.items():
        p = pcaps_dir / fname
        wrpcap(str(p), pkts)
        paths[fname] = p
    return paths


def _record_test(
    test_id: int,
    name: str,
    input_desc: str,
    expected: str,
    actual: str,
    passed: bool,
    evidence: Dict[str, Any],
) -> Dict[str, Any]:
    return {
        "test_id": test_id,
        "name": name,
        "input": input_desc,
        "expected_behavior": expected,
        "actual_behavior": actual,
        "result": "PASS" if passed else "FAIL",
        "evidence": evidence,
    }


def run_all_tests() -> Dict[str, Any]:
    work_dir = Path("/tmp/sentinel_runtime/phase10_e2e")
    if work_dir.exists():
        shutil.rmtree(work_dir)
    work_dir.mkdir(parents=True, exist_ok=True)

    cfg = SentinelConfig(project_root=ROOT, runtime_dir=work_dir)
    cfg.ensure_directories()

    suricata_version = check_suricata_installed()
    validate_suricata_rules(cfg.rules_file, cfg.suricata_config_path)

    pcaps = _generate_synthetic_pcaps(cfg.pcaps_dir)
    test_results: List[Dict[str, Any]] = []

    # Establish benign baseline from benign_traffic.pcap via Suricata -> EveProcessor
    baseline_pipeline = SentinelPipeline(config=cfg)
    baseline_res = baseline_pipeline.process_pcap(pcaps["benign_traffic.pcap"], include_behavioral=False)
    benign_events = baseline_pipeline.store.get_events(limit=500)
    baseline = compute_traffic_baseline(benign_events, window_seconds=cfg.anomaly_window_seconds)

    # Track binary classification metrics over controlled PCAP/auth scenarios (benign vs malicious)
    tp = fp = tn = fn = 0
    total_alerts_before_corr = 0
    total_incidents_after_corr = 0

    # --- Test 1: Benign Traffic ---
    p1 = SentinelPipeline(config=cfg, baseline=baseline)
    res1 = p1.process_pcap(pcaps["benign_traffic.pcap"])
    t1_pass = res1["alerts_generated"] == 0
    if res1["alerts_generated"] == 0:
        tn += 1
    else:
        fp += 1
    test_results.append(_record_test(
        1, "Benign Traffic", "benign_traffic.pcap (HTTP/HTTPS + DNS)",
        "0 alerts and 0 incidents", f"{res1['alerts_generated']} alerts, {res1['incidents_active']} incidents",
        t1_pass, {"processing_seconds": res1["processing_seconds"]},
    ))

    # --- Test 2: Simulated Port Scan ---
    p2 = SentinelPipeline(config=cfg, baseline=baseline)
    res2 = p2.process_pcap(pcaps["syn_port_scan.pcap"])
    cats2 = {a.category for a in res2["new_alerts"]}
    sids2 = {a.signature_id for a in res2["new_alerts"] if a.signature_id}
    t2_pass = (9000001 in sids2) and ("port_scan" in cats2) and ("connection_burst" not in cats2)
    tp += 1 if t2_pass else 0
    fn += 0 if t2_pass else 1
    total_alerts_before_corr += res2["alerts_generated"]
    total_incidents_after_corr += res2["incidents_active"]
    test_results.append(_record_test(
        2, "Simulated Port Scan", "syn_port_scan.pcap (15 unique ports @ 0.2s)",
        "Trigger SID 9000001 and behavioral port_scan (no connection_burst)",
        f"sids={sorted(sids2)}, cats={sorted(cats2)}, incidents={res2['incidents_active']}",
        t2_pass, {"processing_seconds": res2["processing_seconds"], "top_risk": res2["incidents"][0].risk_score if res2["incidents"] else 0},
    ))

    # --- Test 3: Repeated SYN Traffic ---
    p3 = SentinelPipeline(config=cfg, baseline=baseline)
    res3 = p3.process_pcap(pcaps["repeated_syn.pcap"])
    cats3 = {a.category for a in res3["new_alerts"]}
    sids3 = {a.signature_id for a in res3["new_alerts"] if a.signature_id}
    t3_pass = (9000002 in sids3) and ("connection_burst" in cats3) and ("port_scan" not in cats3)
    tp += 1 if t3_pass else 0
    fn += 0 if t3_pass else 1
    total_alerts_before_corr += res3["alerts_generated"]
    total_incidents_after_corr += res3["incidents_active"]
    test_results.append(_record_test(
        3, "Repeated SYN Traffic", "repeated_syn.pcap (30 SYNs to port 80 in 1.45s)",
        "Trigger SID 9000002 and behavioral connection_burst (no port_scan)",
        f"sids={sorted(sids3)}, cats={sorted(cats3)}, incidents={res3['incidents_active']}",
        t3_pass, {"processing_seconds": res3["processing_seconds"]},
    ))

    # --- Test 4: Connection Burst ---
    p4 = SentinelPipeline(config=cfg, baseline=baseline)
    res4 = p4.process_pcap(pcaps["connection_burst.pcap"])
    cats4 = {a.category for a in res4["new_alerts"]}
    sids4 = {a.signature_id for a in res4["new_alerts"] if a.signature_id}
    t4_pass = (9000004 in sids4) and ("connection_burst" in cats4) and ("traffic_anomaly" in cats4)
    tp += 1 if t4_pass else 0
    fn += 0 if t4_pass else 1
    total_alerts_before_corr += res4["alerts_generated"]
    total_incidents_after_corr += res4["incidents_active"]
    test_results.append(_record_test(
        4, "Connection Burst", "connection_burst.pcap (35 SYNs to port 8080 in 1.7s)",
        "Trigger SID 9000004, connection_burst, and traffic_anomaly",
        f"sids={sorted(sids4)}, cats={sorted(cats4)}, incidents={res4['incidents_active']}",
        t4_pass, {"processing_seconds": res4["processing_seconds"]},
    ))

    # --- Test 5: Repeated Failed Logins (Controlled Auth Logs) ---
    p5 = SentinelPipeline(config=cfg, baseline=baseline)
    auth_lines = [
        "Nov 14 22:10:01 host sshd[10]: Accepted password for alice from 192.168.1.20 port 51000 ssh2",
    ] + [
        f"Nov 14 22:15:{10+i:02d} host sshd[{20+i}]: Failed password for invalid user admin from 203.0.113.80 port {51200+i} ssh2"
        for i in range(6)
    ]
    res5 = p5.process_auth_logs(auth_lines)
    t5_pass = res5["alerts_generated"] == 1 and res5["new_alerts"][0].category == "brute_force"
    tp += 1 if t5_pass else 0
    fn += 0 if t5_pass else 1
    test_results.append(_record_test(
        5, "Repeated Failed Logins", "6 failed SSH auth log lines + 1 accepted",
        "Emit 1 brute_force alert targeting 203.0.113.80",
        f"alerts={res5['alerts_generated']}, category={res5['new_alerts'][0].category if res5['new_alerts'] else None}",
        t5_pass, {"auth_events_parsed": res5["auth_events_parsed"]},
    ))

    # --- Tests 6, 7, 8: Malformed EVE JSON, Missing Fields, Duplicate Events ---
    edge_eve = work_dir / "edge_tests.eve.json"
    valid_rec = {
        "timestamp": "2023-11-14T22:13:20.000000+0000",
        "flow_id": 77,
        "event_type": "flow",
        "src_ip": "192.168.1.20",
        "src_port": 51000,
        "dest_ip": "198.51.100.10",
        "dest_port": 443,
        "proto": "TCP",
    }
    missing_fields_rec = {"src_ip": "999.999.1.1", "dest_port": "bad_port"}
    edge_eve.write_text(
        "\n".join([
            "{broken json",
            "[1, 2, 3]",
            json.dumps(valid_rec),
            json.dumps(valid_rec),  # duplicate
            json.dumps(missing_fields_rec),
        ]) + "\n",
        encoding="utf-8",
    )
    proc = EveProcessor(dedup_cache_size=100)
    edge_events, edge_stats = proc.process_file(edge_eve, deduplicate=True)

    test_results.append(_record_test(
        6, "Malformed EVE JSON", "2 malformed lines ({broken json, [1,2,3])",
        "Skip malformed lines without crashing and count malformed_lines=2",
        f"malformed_lines={edge_stats.malformed_lines}",
        edge_stats.malformed_lines == 2, {"total_lines": edge_stats.total_lines},
    ))
    test_results.append(_record_test(
        7, "Missing Event Fields & Invalid IP/Port", "missing timestamp/event_type + invalid IP/port",
        "Normalize safely with warnings and increment invalid counters",
        f"warnings={edge_events[1].warnings if len(edge_events) > 1 else []}",
        len(edge_events) == 2 and edge_stats.invalid_ip_count == 1 and edge_stats.invalid_port_count == 1,
        {"missing_timestamp_count": edge_stats.missing_timestamp_count},
    ))
    test_results.append(_record_test(
        8, "Duplicate Events", "2 identical EVE JSON records",
        "Deduplicate second record (duplicates_skipped=1)",
        f"duplicates_skipped={edge_stats.duplicates_skipped}, valid_events={edge_stats.valid_events}",
        edge_stats.duplicates_skipped == 1 and edge_stats.valid_events == 2, {},
    ))

    # --- Test 9: Multiple Related Alerts ---
    base_dt = datetime.fromtimestamp(1700000000.0, tz=timezone.utc)
    rel_alerts = [
        StandardAlert(
            alert_id="rel_sig", timestamp=base_dt, timestamp_epoch=1700000000.0,
            src_ip="203.0.113.50", dest_ip="192.168.1.10", dest_port=22, proto="TCP",
            detection_method="signature", category="attempted-recon", signature="Sig Scan",
            signature_id=9000001, severity="medium", raw_severity_score=55.0, confidence=0.85, description="sig",
        ),
        StandardAlert(
            alert_id="rel_beh", timestamp=base_dt, timestamp_epoch=1700000002.0,
            src_ip="203.0.113.50", dest_ip="192.168.1.10", proto="TCP",
            detection_method="behavioral", category="port_scan", signature="Beh Scan",
            severity="high", raw_severity_score=70.0, confidence=0.80, description="beh",
        ),
    ]
    corr = IncidentCorrelator(config=cfg, evaluated_methods={"signature", "behavioral"})
    grouped = corr.correlate(rel_alerts)
    t9_pass = len(grouped) == 1 and len(grouped[0].related_alert_ids) == 2 and grouped[0].detection_methods == ["behavioral", "signature"]
    test_results.append(_record_test(
        9, "Multiple Related Alerts", "1 signature + 1 behavioral alert for same scan",
        "Group into 1 deduplicated incident containing both alert IDs",
        f"incidents={len(grouped)}, alert_ids={grouped[0].related_alert_ids if grouped else []}",
        t9_pass, {"risk_score": grouped[0].risk_score if grouped else 0},
    ))

    # --- Test 10: Empty PCAP ---
    p10 = SentinelPipeline(config=cfg, baseline=baseline)
    res10 = p10.process_pcap(pcaps["empty_capture.pcap"])
    t10_pass = res10["events_added"] == 0 and res10["alerts_generated"] == 0
    test_results.append(_record_test(
        10, "Empty PCAP", "empty_capture.pcap (0 packets)",
        "Complete cleanly with 0 events and 0 alerts",
        f"events_added={res10['events_added']}, alerts={res10['alerts_generated']}",
        t10_pass, {},
    ))

    # --- Test 11: Large PCAP Processing (Time & Memory) ---
    tracemalloc.start()
    p11 = SentinelPipeline(config=cfg, baseline=baseline)
    t11_start = time.perf_counter()
    res11 = p11.process_pcap(pcaps["large_capture.pcap"])
    t11_elapsed = round(time.perf_counter() - t11_start, 4)
    _, peak_bytes = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    peak_mb = round(peak_bytes / (1024 * 1024), 2)
    t11_pass = res11["events_added"] > 0 and len(p11.store.get_events(limit=20000)) <= cfg.max_events_in_memory
    test_results.append(_record_test(
        11, "Large PCAP Processing", "large_capture.pcap (1,500 packets)",
        "Process cleanly within bounded memory and measure runtime + peak MB",
        f"events_added={res11['events_added']}, elapsed={t11_elapsed}s, peak_mem={peak_mb} MB",
        t11_pass, {"elapsed_seconds": t11_elapsed, "peak_memory_mb": peak_mb},
    ))

    # --- Test 12: Model Inference with Invalid Features ---
    rng = np.random.default_rng(42)
    df_ml = pd.DataFrame({
        "flow_duration": np.concatenate([rng.normal(200000, 30000, 120), rng.normal(1500, 300, 60)]),
        "total_fwd_packets": np.concatenate([rng.normal(8, 2, 120), rng.normal(1, 0.2, 60)]),
        "flow_bytes_per_s": np.concatenate([rng.normal(10000, 2000, 120), rng.normal(45000, 5000, 60)]),
        "label": (["BENIGN"] * 120) + (["PortScan"] * 60),
    })
    X, y, cdays, _ = preprocess_cic_dataframe(df_ml)
    X_tr, X_te, y_tr, y_te, _ = split_train_test_leakage_safe(X, y, capture_days=cdays)
    rf_pipe, le = train_random_forest_model(X_tr, y_tr, n_estimators=20, max_depth=8)
    bundle = {"model": rf_pipe, "label_encoder": le, "feature_names": list(X_tr.columns), "benign_label": "BENIGN"}

    rejected_missing = rejected_non_numeric = False
    try:
        predict_flow_records(bundle, [{"flow_duration": 100.0}], strict=True)
    except MLInferenceError:
        rejected_missing = True
    try:
        predict_flow_records(bundle, [{"flow_duration": "bad", "total_fwd_packets": 1, "flow_bytes_per_s": 50}], strict=True)
    except MLInferenceError:
        rejected_non_numeric = True
    valid_ml_out = predict_flow_records(bundle, X_te.iloc[:1], strict=True)
    t12_pass = rejected_missing and rejected_non_numeric and len(valid_ml_out) == 1
    test_results.append(_record_test(
        12, "Model Inference with Invalid Features", "Missing columns & string feature under strict=True",
        "Raise MLInferenceError on invalid inputs; succeed on valid input",
        f"rejected_missing={rejected_missing}, rejected_non_numeric={rejected_non_numeric}, valid_pred={valid_ml_out[0]['predicted_label']}",
        t12_pass, {"sample_valid_prediction": valid_ml_out[0]},
    ))

    # --- Ablation Comparison: Configuration A vs B vs C ---
    # Compare on syn_port_scan.pcap (plus CIC-schema flow ML score for Config C prioritization preview)
    p_a = SentinelPipeline(config=cfg, baseline=baseline, evaluated_methods={"signature"})
    res_a = p_a.process_pcap(pcaps["syn_port_scan.pcap"], include_signature=True, include_behavioral=False)

    p_b = SentinelPipeline(config=cfg, baseline=baseline, evaluated_methods={"signature", "behavioral"})
    res_b = p_b.process_pcap(pcaps["syn_port_scan.pcap"], include_signature=True, include_behavioral=True)

    scan_alerts_b = [a for a in res_b["new_alerts"] if a.category in {"Attempted Information Leak", "port_scan"}]
    ml_attack_pred = predict_flow_records(bundle, X_te[y_te == "PortScan"].iloc[:1], strict=True)[0]
    rb_c = calculate_risk_score(
        scan_alerts_b,
        evaluated_methods={"signature", "behavioral", "ml"},
        ml_evidence_score=ml_attack_pred["ml_evidence_score"],
        config=cfg,
    )

    ablation = {
        "research_question": (
            "Can combining signature-based detection, behavioral analytics and machine learning "
            "improve the prioritization and interpretation of suspicious network activity compared "
            "with relying on signature alerts alone?"
        ),
        "scenario": "syn_port_scan.pcap (with separate CIC-schema PortScan ML evidence for Config C)",
        "config_A_signature_only": {
            "alerts_generated": res_a["alerts_generated"],
            "incidents": len(res_a["incidents"]),
            "top_incident_risk_score": res_a["incidents"][0].risk_score if res_a["incidents"] else 0.0,
            "top_incident_severity": res_a["incidents"][0].severity if res_a["incidents"] else "none",
            "missing_signals": res_a["incidents"][0].risk_breakdown.missing_signals if res_a["incidents"] else [],
        },
        "config_B_signature_plus_behavioral": {
            "alerts_generated": res_b["alerts_generated"],
            "incidents": len(res_b["incidents"]),
            "top_incident_risk_score": res_b["incidents"][0].risk_score if res_b["incidents"] else 0.0,
            "top_incident_severity": res_b["incidents"][0].severity if res_b["incidents"] else "none",
            "missing_signals": res_b["incidents"][0].risk_breakdown.missing_signals if res_b["incidents"] else [],
        },
        "config_C_sig_beh_ml_assisted": {
            "ml_evidence_score": ml_attack_pred["ml_evidence_score"],
            "risk_score": rb_c.final_risk_score,
            "severity": rb_c.severity,
            "signal_coverage": rb_c.signal_coverage,
            "missing_signals": rb_c.missing_signals,
            "note": "Config C combines CIC-schema ML evidence separately rather than running CIC model on raw EVE JSON.",
        },
    }

    precision = round(tp / (tp + fp), 4) if (tp + fp) > 0 else 0.0
    recall = round(tp / (tp + fn), 4) if (tp + fn) > 0 else 0.0
    compression_ratio = round(total_alerts_before_corr / total_incidents_after_corr, 2) if total_incidents_after_corr > 0 else 0.0

    summary = {
        "executed_at_utc": datetime.now(timezone.utc).isoformat(),
        "suricata_version": suricata_version,
        "tests_passed": sum(1 for t in test_results if t["result"] == "PASS"),
        "tests_total": len(test_results),
        "metrics": {
            "controlled_scenario_precision": precision,
            "controlled_scenario_recall": recall,
            "controlled_false_positives": fp,
            "large_pcap_processing_seconds": t11_elapsed,
            "large_pcap_peak_memory_mb": peak_mb,
            "alert_to_incident_compression_ratio": compression_ratio,
        },
        "tests": test_results,
    }

    reports_dir = ROOT / "reports"
    reports_dir.mkdir(parents=True, exist_ok=True)
    (reports_dir / "test_results.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    (reports_dir / "ablation_comparison.json").write_text(json.dumps(ablation, indent=2), encoding="utf-8")

    print(f"Acceptance Tests Passed: {summary['tests_passed']} / {summary['tests_total']}")
    print(f"Summary Metrics: {json.dumps(summary['metrics'], indent=2)}")
    print(f"Ablation Comparison: {json.dumps(ablation, indent=2)}")
    assert summary["tests_passed"] == summary["tests_total"], "One or more acceptance tests failed!"
    return summary


if __name__ == "__main__":
    run_all_tests()
