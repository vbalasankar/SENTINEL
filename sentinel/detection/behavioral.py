"""Custom behavioral intrusion detection algorithms for SENTINEL (Phase 4).

Detectors implemented:
A. Port scan detection (unique destination ports per source IP within a time window)
B. Connection burst detection (connection frequency compared against baseline activity)
C. Brute-force detection (exclusively from verified failed authentication logs)
D. Traffic anomaly detection (statistical deviation + one-way flow ratio vs baseline)
"""

from __future__ import annotations

import hashlib
import json
import re
import statistics
from collections import defaultdict, deque
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Deque, Dict, Iterable, List, Optional, Set, Tuple

from sentinel.core.config import SentinelConfig
from sentinel.core.schemas import AuthEvent, NormalizedEvent, StandardAlert
from sentinel.ingestion.eve_parser import normalize_timestamp, validate_ip, validate_port

_CONNECTION_EVENT_TYPES: Set[str] = {"flow", "dns", "http", "tls"}
_NETWORK_EVENT_TYPES: Set[str] = {"flow", "alert", "dns", "http", "tls"}

# Matches standard OpenSSH syslog messages:
# e.g. "Nov 14 22:15:01 host sshd[123]: Failed password for invalid user admin from 203.0.113.80 port 51234 ssh2"
_SSHD_REGEX = re.compile(
    r"^(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"\S+\s+sshd\[\d+\]:\s+(?P<outcome>Failed|Accepted)\s+\S+\s+for\s+"
    r"(?:invalid\s+user\s+)?(?P<user>\S+)\s+from\s+(?P<src_ip>\S+)\s+port\s+(?P<src_port>\d+)"
)
_MONTH_MAP = {
    "Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6,
    "Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12,
}


@dataclass
class TrafficBaseline:
    """Statistical baseline computed from normal/benign network activity."""

    window_seconds: int
    mean_flows_per_window: float
    std_flows_per_window: float
    median_flows_per_window: float
    mean_bytes_per_window: float
    std_bytes_per_window: float
    mean_packets_per_window: float
    std_packets_per_window: float
    sample_windows: int


def _make_alert_id(prefix: str, key: str, ts_epoch: float) -> str:
    raw = f"{prefix}:{key}:{round(ts_epoch, 3)}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:20]


def _severity_from_score(score: float) -> str:
    if score >= 80.0:
        return "critical"
    if score >= 60.0:
        return "high"
    if score >= 30.0:
        return "medium"
    return "low"


def _event_bytes_and_packets(ev: NormalizedEvent) -> Tuple[int, int, bool]:
    """Extract (total_bytes, total_packets, is_one_way) from a NormalizedEvent."""
    if ev.event_type == "flow":
        pkts_srv = int(ev.details.get("pkts_toserver") or 0)
        pkts_cli = int(ev.details.get("pkts_toclient") or 0)
        bytes_srv = int(ev.details.get("bytes_toserver") or 0)
        bytes_cli = int(ev.details.get("bytes_toclient") or 0)
        is_one_way = pkts_srv > 0 and pkts_cli == 0
        return bytes_srv + bytes_cli, pkts_srv + pkts_cli, is_one_way
    return int(ev.details.get("length") or 0), 1, False


def compute_traffic_baseline(
    events: Iterable[NormalizedEvent],
    window_seconds: int = 10,
) -> TrafficBaseline:
    """Compute per-source windowed traffic statistics from baseline events."""
    if window_seconds < 1:
        raise ValueError("window_seconds must be >= 1")

    buckets: Dict[Tuple[str, int], Dict[str, int]] = defaultdict(
        lambda: {"flows": 0, "bytes": 0, "packets": 0}
    )

    for ev in events:
        if ev.event_type not in _CONNECTION_EVENT_TYPES or not ev.src_ip:
            continue
        bucket_id = int(ev.timestamp_epoch // window_seconds)
        b = buckets[(ev.src_ip, bucket_id)]
        ev_bytes, ev_pkts, _ = _event_bytes_and_packets(ev)
        b["flows"] += 1
        b["bytes"] += ev_bytes
        b["packets"] += ev_pkts

    if not buckets:
        return TrafficBaseline(
            window_seconds=window_seconds,
            mean_flows_per_window=1.0,
            std_flows_per_window=1.0,
            median_flows_per_window=1.0,
            mean_bytes_per_window=500.0,
            std_bytes_per_window=500.0,
            mean_packets_per_window=5.0,
            std_packets_per_window=3.0,
            sample_windows=0,
        )

    flow_vals = [float(v["flows"]) for v in buckets.values()]
    byte_vals = [float(v["bytes"]) for v in buckets.values()]
    pkt_vals = [float(v["packets"]) for v in buckets.values()]

    return TrafficBaseline(
        window_seconds=window_seconds,
        mean_flows_per_window=statistics.mean(flow_vals),
        std_flows_per_window=statistics.pstdev(flow_vals) if len(flow_vals) > 1 else 0.0,
        median_flows_per_window=statistics.median(flow_vals),
        mean_bytes_per_window=statistics.mean(byte_vals),
        std_bytes_per_window=statistics.pstdev(byte_vals) if len(byte_vals) > 1 else 0.0,
        mean_packets_per_window=statistics.mean(pkt_vals),
        std_packets_per_window=statistics.pstdev(pkt_vals) if len(pkt_vals) > 1 else 0.0,
        sample_windows=len(buckets),
    )


def parse_auth_log_lines(
    lines: Iterable[str],
    default_year: int = 2023,
) -> List[AuthEvent]:
    """Parse JSONL or OpenSSH syslog authentication lines into AuthEvent objects."""
    parsed: List[AuthEvent] = []

    for idx, raw_line in enumerate(lines, start=1):
        line = raw_line.strip()
        if not line:
            continue

        # Attempt JSONL structured auth log first
        if line.startswith("{"):
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                rec = None
            if isinstance(rec, dict):
                dt, epoch, _ = normalize_timestamp(rec.get("timestamp"))
                raw_status = str(rec.get("status", "unknown")).strip().lower()
                status = raw_status if raw_status in {"failed", "accepted"} else "unknown"
                ev_id = hashlib.sha256(f"auth:{idx}:{line}".encode("utf-8")).hexdigest()[:20]
                parsed.append(
                    AuthEvent(
                        event_id=ev_id,
                        timestamp=dt,
                        timestamp_epoch=epoch,
                        src_ip=validate_ip(rec.get("src_ip")),
                        dest_ip=validate_ip(rec.get("dest_ip")),
                        dest_port=validate_port(rec.get("dest_port")),
                        username=str(rec.get("username")) if rec.get("username") else None,
                        service=str(rec.get("service", "ssh")).lower(),
                        status=status,  # type: ignore[arg-type]
                        raw_line=line,
                    )
                )
                continue

        # Fallback: OpenSSH syslog line
        match = _SSHD_REGEX.match(line)
        if match:
            month_num = _MONTH_MAP.get(match.group("month"), 1)
            day_num = int(match.group("day"))
            hh, mm, ss = (int(p) for p in match.group("time").split(":"))
            dt = datetime(default_year, month_num, day_num, hh, mm, ss, tzinfo=timezone.utc)
            outcome = match.group("outcome").lower()
            status = "failed" if outcome == "failed" else "accepted"
            ev_id = hashlib.sha256(f"sshd:{idx}:{line}".encode("utf-8")).hexdigest()[:20]
            parsed.append(
                AuthEvent(
                    event_id=ev_id,
                    timestamp=dt,
                    timestamp_epoch=dt.timestamp(),
                    src_ip=validate_ip(match.group("src_ip")),
                    dest_port=22,
                    username=match.group("user"),
                    service="ssh",
                    status=status,  # type: ignore[arg-type]
                    raw_line=line,
                )
            )

    parsed.sort(key=lambda e: e.timestamp_epoch)
    return parsed


def detect_port_scans(
    events: Iterable[NormalizedEvent],
    config: Optional[SentinelConfig] = None,
) -> List[StandardAlert]:
    """Detector A: Identify source IPs probing >= threshold unique destination ports in a window."""
    cfg = config or SentinelConfig()
    threshold = cfg.port_scan_unique_ports_threshold
    window_sec = cfg.port_scan_window_seconds

    candidates = [
        ev for ev in events
        if ev.event_type in _NETWORK_EVENT_TYPES and ev.src_ip and ev.dest_port is not None
    ]
    candidates.sort(key=lambda e: e.timestamp_epoch)

    windows: Dict[str, Deque[NormalizedEvent]] = defaultdict(deque)
    active_triggers: Dict[str, float] = {}
    alerts: List[StandardAlert] = []

    def _emit_port_scan(src_ip: str, win: Deque[NormalizedEvent]) -> None:
        unique_ports = sorted({int(e.dest_port) for e in win if e.dest_port is not None})
        if len(unique_ports) < threshold:
            return
        target_ips = sorted({e.dest_ip for e in win if e.dest_ip})
        first_ev = win[0]
        last_ev = win[-1]
        raw_score = min(95.0, 55.0 + 2.5 * (len(unique_ports) - threshold))
        confidence = min(0.96, 0.70 + 0.02 * (len(unique_ports) - threshold))
        alerts.append(
            StandardAlert(
                alert_id=_make_alert_id("pscan", src_ip, last_ev.timestamp_epoch),
                timestamp=last_ev.timestamp,
                timestamp_epoch=last_ev.timestamp_epoch,
                src_ip=src_ip,
                dest_ip=target_ips[0] if len(target_ips) == 1 else None,
                dest_port=None,
                proto="TCP",
                detection_method="behavioral",
                category="port_scan",
                signature="SENTINEL Behavioral Port Scan Detected",
                severity=_severity_from_score(raw_score),  # type: ignore[arg-type]
                raw_severity_score=round(raw_score, 2),
                confidence=round(confidence, 3),
                description=(
                    f"Source {src_ip} probed {len(unique_ports)} unique destination ports "
                    f"within {window_sec}s (threshold={threshold})."
                ),
                evidence={
                    "unique_dest_ports_count": len(unique_ports),
                    "sample_dest_ports": unique_ports[:30],
                    "target_ips": target_ips,
                    "event_count_in_window": len(win),
                    "window_seconds": window_sec,
                    "threshold": threshold,
                    "first_seen": first_ev.timestamp.isoformat(),
                    "last_seen": last_ev.timestamp.isoformat(),
                },
                related_event_ids=[e.event_id for e in win][:50],
            )
        )

    for ev in candidates:
        src_ip = str(ev.src_ip)
        win = windows[src_ip]

        # If an active trigger window has elapsed, finalize it before advancing
        if src_ip in active_triggers and (ev.timestamp_epoch - active_triggers[src_ip]) > window_sec:
            _emit_port_scan(src_ip, win)
            win.clear()
            del active_triggers[src_ip]

        win.append(ev)
        cutoff = ev.timestamp_epoch - window_sec
        while win and win[0].timestamp_epoch < cutoff:
            win.popleft()

        unique_ports = {e.dest_port for e in win if e.dest_port is not None}
        if len(unique_ports) >= threshold and src_ip not in active_triggers:
            active_triggers[src_ip] = win[0].timestamp_epoch

    for src_ip, _ in list(active_triggers.items()):
        _emit_port_scan(src_ip, windows[src_ip])

    alerts.sort(key=lambda a: a.timestamp_epoch)
    return alerts


def detect_connection_bursts(
    events: Iterable[NormalizedEvent],
    config: Optional[SentinelConfig] = None,
    baseline: Optional[TrafficBaseline] = None,
) -> List[StandardAlert]:
    """Detector B: Identify abnormally high connection rates compared to baseline."""
    cfg = config or SentinelConfig()
    window_sec = cfg.connection_burst_window_seconds
    abs_threshold = cfg.connection_burst_count_threshold
    multiplier = cfg.connection_burst_baseline_multiplier

    candidates = [
        ev for ev in events
        if ev.event_type in _CONNECTION_EVENT_TYPES and ev.src_ip
    ]
    candidates.sort(key=lambda e: e.timestamp_epoch)

    if baseline is not None and baseline.sample_windows > 0:
        baseline_rate = max(1.0, baseline.median_flows_per_window)
    else:
        # Compute internal median rate across source buckets if >= 3 windows exist
        bucket_counts: Dict[Tuple[str, int], int] = defaultdict(int)
        for ev in candidates:
            bucket_counts[(str(ev.src_ip), int(ev.timestamp_epoch // window_sec))] += 1
        if len(bucket_counts) >= 3:
            baseline_rate = max(1.0, float(statistics.median(bucket_counts.values())))
        else:
            baseline_rate = 1.0

    effective_threshold = max(float(abs_threshold), multiplier * baseline_rate)

    windows: Dict[str, Deque[NormalizedEvent]] = defaultdict(deque)
    active_triggers: Dict[str, float] = {}
    alerts: List[StandardAlert] = []

    def _emit_burst(src_ip: str, win: Deque[NormalizedEvent]) -> None:
        count = len(win)
        if count < effective_threshold:
            return
        first_ev = win[0]
        last_ev = win[-1]
        burst_ratio = count / baseline_rate
        target_ips = sorted({e.dest_ip for e in win if e.dest_ip})
        target_ports = sorted({int(e.dest_port) for e in win if e.dest_port is not None})
        raw_score = min(92.0, 50.0 + 1.5 * (count - effective_threshold))
        confidence = min(0.95, 0.68 + 0.01 * (count - effective_threshold))
        alerts.append(
            StandardAlert(
                alert_id=_make_alert_id("cburst", src_ip, last_ev.timestamp_epoch),
                timestamp=last_ev.timestamp,
                timestamp_epoch=last_ev.timestamp_epoch,
                src_ip=src_ip,
                dest_ip=target_ips[0] if len(target_ips) == 1 else None,
                dest_port=target_ports[0] if len(target_ports) == 1 else None,
                proto=last_ev.proto,
                detection_method="behavioral",
                category="connection_burst",
                signature="SENTINEL Behavioral Connection Burst Detected",
                severity=_severity_from_score(raw_score),  # type: ignore[arg-type]
                raw_severity_score=round(raw_score, 2),
                confidence=round(confidence, 3),
                description=(
                    f"Source {src_ip} initiated {count} connections in {window_sec}s "
                    f"({burst_ratio:.1f}x baseline={baseline_rate:.1f}/window)."
                ),
                evidence={
                    "observed_connections": count,
                    "baseline_rate_per_window": round(baseline_rate, 2),
                    "burst_ratio": round(burst_ratio, 2),
                    "effective_threshold": round(effective_threshold, 2),
                    "window_seconds": window_sec,
                    "target_ips": target_ips,
                    "target_ports": target_ports[:20],
                    "first_seen": first_ev.timestamp.isoformat(),
                    "last_seen": last_ev.timestamp.isoformat(),
                },
                related_event_ids=[e.event_id for e in win][:50],
            )
        )

    for ev in candidates:
        src_ip = str(ev.src_ip)
        win = windows[src_ip]
        if src_ip in active_triggers and (ev.timestamp_epoch - active_triggers[src_ip]) > window_sec:
            _emit_burst(src_ip, win)
            win.clear()
            del active_triggers[src_ip]

        win.append(ev)
        cutoff = ev.timestamp_epoch - window_sec
        while win and win[0].timestamp_epoch < cutoff:
            win.popleft()

        if len(win) >= effective_threshold and src_ip not in active_triggers:
            active_triggers[src_ip] = win[0].timestamp_epoch

    for src_ip in list(active_triggers.keys()):
        _emit_burst(src_ip, windows[src_ip])

    alerts.sort(key=lambda a: a.timestamp_epoch)
    return alerts


def detect_brute_force(
    auth_events: Iterable[AuthEvent],
    config: Optional[SentinelConfig] = None,
) -> List[StandardAlert]:
    """Detector C: Detect brute-force attacks strictly from failed authentication logs."""
    cfg = config or SentinelConfig()
    threshold = cfg.brute_force_failed_attempts_threshold
    window_sec = cfg.brute_force_window_seconds

    failed_events = [
        ev for ev in auth_events
        if ev.status == "failed" and ev.src_ip
    ]
    failed_events.sort(key=lambda e: e.timestamp_epoch)

    windows: Dict[str, Deque[AuthEvent]] = defaultdict(deque)
    active_triggers: Dict[str, float] = {}
    alerts: List[StandardAlert] = []

    def _emit_brute_force(src_ip: str, win: Deque[AuthEvent]) -> None:
        count = len(win)
        if count < threshold:
            return
        first_ev = win[0]
        last_ev = win[-1]
        usernames = sorted({e.username for e in win if e.username})
        services = sorted({e.service for e in win})
        target_ips = sorted({e.dest_ip for e in win if e.dest_ip})
        raw_score = min(95.0, 62.0 + 3.0 * (count - threshold))
        confidence = min(0.98, 0.78 + 0.02 * (count - threshold))
        alerts.append(
            StandardAlert(
                alert_id=_make_alert_id("bruteforce", src_ip, last_ev.timestamp_epoch),
                timestamp=last_ev.timestamp,
                timestamp_epoch=last_ev.timestamp_epoch,
                src_ip=src_ip,
                dest_ip=target_ips[0] if len(target_ips) == 1 else None,
                dest_port=last_ev.dest_port,
                proto="TCP",
                detection_method="behavioral",
                category="brute_force",
                signature="SENTINEL Authentication Brute Force Detected",
                severity=_severity_from_score(raw_score),  # type: ignore[arg-type]
                raw_severity_score=round(raw_score, 2),
                confidence=round(confidence, 3),
                description=(
                    f"Source {src_ip} generated {count} failed authentication attempts "
                    f"for {len(usernames)} user(s) within {window_sec}s."
                ),
                evidence={
                    "failed_attempts_count": count,
                    "targeted_usernames": usernames[:20],
                    "services": services,
                    "target_ips": target_ips,
                    "window_seconds": window_sec,
                    "threshold": threshold,
                    "first_seen": first_ev.timestamp.isoformat(),
                    "last_seen": last_ev.timestamp.isoformat(),
                    "sample_log_lines": [e.raw_line for e in list(win)[:3]],
                },
                related_event_ids=[e.event_id for e in win][:50],
            )
        )

    for ev in failed_events:
        src_ip = str(ev.src_ip)
        win = windows[src_ip]
        if src_ip in active_triggers and (ev.timestamp_epoch - active_triggers[src_ip]) > window_sec:
            _emit_brute_force(src_ip, win)
            win.clear()
            del active_triggers[src_ip]

        win.append(ev)
        cutoff = ev.timestamp_epoch - window_sec
        while win and win[0].timestamp_epoch < cutoff:
            win.popleft()

        if len(win) >= threshold and src_ip not in active_triggers:
            active_triggers[src_ip] = win[0].timestamp_epoch

    for src_ip in list(active_triggers.keys()):
        _emit_brute_force(src_ip, windows[src_ip])

    alerts.sort(key=lambda a: a.timestamp_epoch)
    return alerts


def detect_traffic_anomalies(
    events: Iterable[NormalizedEvent],
    config: Optional[SentinelConfig] = None,
    baseline: Optional[TrafficBaseline] = None,
) -> List[StandardAlert]:
    """Detector D: Detect windowed traffic deviations (z-score + one-way flow ratio) vs baseline."""
    cfg = config or SentinelConfig()
    window_sec = cfg.anomaly_window_seconds
    z_thresh = cfg.anomaly_zscore_threshold
    min_flows = cfg.anomaly_min_flows_threshold
    one_way_thresh = cfg.anomaly_one_way_ratio_threshold

    event_list = [
        ev for ev in events
        if ev.event_type in _CONNECTION_EVENT_TYPES and ev.src_ip
    ]
    if not event_list:
        return []

    base = baseline if baseline is not None else compute_traffic_baseline(event_list, window_seconds=window_sec)

    buckets: Dict[Tuple[str, int], List[NormalizedEvent]] = defaultdict(list)
    for ev in event_list:
        buckets[(str(ev.src_ip), int(ev.timestamp_epoch // window_sec))].append(ev)

    flow_std_floor = max(base.std_flows_per_window, 1.5)
    byte_std_floor = max(base.std_bytes_per_window, 500.0)

    alerts: List[StandardAlert] = []
    for (src_ip, bucket_id), win_events in sorted(buckets.items(), key=lambda kv: kv[0][1]):
        flow_count = len(win_events)
        if flow_count < min_flows:
            continue

        total_bytes = 0
        total_packets = 0
        one_way_count = 0
        flow_events_count = 0

        for ev in win_events:
            ev_bytes, ev_pkts, is_one_way = _event_bytes_and_packets(ev)
            total_bytes += ev_bytes
            total_packets += ev_pkts
            if ev.event_type == "flow":
                flow_events_count += 1
                if is_one_way:
                    one_way_count += 1

        flow_z = (flow_count - base.mean_flows_per_window) / flow_std_floor
        bytes_z = (total_bytes - base.mean_bytes_per_window) / byte_std_floor
        one_way_ratio = (one_way_count / flow_events_count) if flow_events_count > 0 else 0.0

        reasons: List[str] = []
        if flow_z >= z_thresh:
            reasons.append(f"flow_rate_z={flow_z:.2f} >= {z_thresh}")
        if bytes_z >= z_thresh:
            reasons.append(f"byte_volume_z={bytes_z:.2f} >= {z_thresh}")
        if one_way_ratio >= one_way_thresh and flow_events_count >= min_flows:
            reasons.append(f"one_way_flow_ratio={one_way_ratio:.2f} >= {one_way_thresh}")

        if not reasons:
            continue

        last_ev = max(win_events, key=lambda e: e.timestamp_epoch)
        target_ips = sorted({e.dest_ip for e in win_events if e.dest_ip})
        max_z = max(flow_z, bytes_z, 0.0)
        raw_score = min(90.0, 40.0 + min(30.0, max_z * 4.0) + (20.0 if one_way_ratio >= one_way_thresh else 0.0))
        confidence = min(0.92, 0.60 + 0.10 * len(reasons))

        alerts.append(
            StandardAlert(
                alert_id=_make_alert_id("tanom", f"{src_ip}:{bucket_id}", last_ev.timestamp_epoch),
                timestamp=last_ev.timestamp,
                timestamp_epoch=last_ev.timestamp_epoch,
                src_ip=src_ip,
                dest_ip=target_ips[0] if len(target_ips) == 1 else None,
                proto=last_ev.proto,
                detection_method="behavioral",
                category="traffic_anomaly",
                signature="SENTINEL Behavioral Traffic Anomaly Detected",
                severity=_severity_from_score(raw_score),  # type: ignore[arg-type]
                raw_severity_score=round(raw_score, 2),
                confidence=round(confidence, 3),
                description=f"Anomalous traffic window for {src_ip}: {', '.join(reasons)}.",
                evidence={
                    "window_bucket": bucket_id,
                    "window_seconds": window_sec,
                    "observed_flows": flow_count,
                    "observed_bytes": total_bytes,
                    "observed_packets": total_packets,
                    "one_way_flow_ratio": round(one_way_ratio, 3),
                    "flow_zscore": round(flow_z, 2),
                    "bytes_zscore": round(bytes_z, 2),
                    "baseline_mean_flows": round(base.mean_flows_per_window, 2),
                    "baseline_mean_bytes": round(base.mean_bytes_per_window, 2),
                    "baseline_sample_windows": base.sample_windows,
                    "triggered_reasons": reasons,
                    "target_ips": target_ips,
                },
                related_event_ids=[e.event_id for e in win_events][:50],
            )
        )

    return alerts


class BehavioralDetector:
    """Unified runner executing all four SENTINEL behavioral detection algorithms."""

    def __init__(self, config: Optional[SentinelConfig] = None) -> None:
        self.config = config or SentinelConfig()

    def analyze(
        self,
        events: Iterable[NormalizedEvent],
        auth_events: Optional[Iterable[AuthEvent]] = None,
        baseline: Optional[TrafficBaseline] = None,
    ) -> List[StandardAlert]:
        event_list = list(events)
        alerts: List[StandardAlert] = []
        alerts.extend(detect_port_scans(event_list, self.config))
        alerts.extend(detect_connection_bursts(event_list, self.config, baseline=baseline))
        alerts.extend(detect_traffic_anomalies(event_list, self.config, baseline=baseline))
        if auth_events is not None:
            alerts.extend(detect_brute_force(auth_events, self.config))
        alerts.sort(key=lambda a: a.timestamp_epoch)
        return alerts
