"""Signature wrapper and custom behavioral detection modules (Phases 2 & 4)."""

from sentinel.detection.behavioral import (
    BehavioralDetector,
    TrafficBaseline,
    compute_traffic_baseline,
    detect_brute_force,
    detect_connection_bursts,
    detect_port_scans,
    detect_traffic_anomalies,
    parse_auth_log_lines,
)
from sentinel.detection.suricata_runner import (
    SuricataRunResult,
    check_suricata_installed,
    parse_eve_alerts,
    run_suricata_on_pcap,
    validate_suricata_rules,
)

__all__ = [
    "BehavioralDetector",
    "SuricataRunResult",
    "TrafficBaseline",
    "check_suricata_installed",
    "compute_traffic_baseline",
    "detect_brute_force",
    "detect_connection_bursts",
    "detect_port_scans",
    "detect_traffic_anomalies",
    "parse_auth_log_lines",
    "parse_eve_alerts",
    "run_suricata_on_pcap",
    "validate_suricata_rules",
]
