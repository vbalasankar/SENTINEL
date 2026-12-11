from __future__ import annotations

import hashlib
import json
import re
import statistics
from collections import defaultdict, deque
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Deque, Dict, Iterable, List, Optional, Set, Tuple

from sentinel.core.config import SentinelConfig
from sentinel.core.schemas import AuthEvent, NormalizedEvent, StandardAlert
from sentinel.ingestion.eve_parser import normalize_timestamp, validate_ip, validate_port

_CONN_TYPES: Set[str] = {"flow", "dns", "http", "tls"}
_NET_TYPES: Set[str] = {"flow", "alert", "dns", "http", "tls"}

_SSHD_RE = re.compile(
    r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<tm>\d{2}:\d{2}:\d{2})\s+"
    r"\S+\s+sshd\[\d+\]:\s+(?P<out>Failed|Accepted)\s+\S+\s+for\s+"
    r"(?:invalid\s+user\s+)?(?P<usr>\S+)\s+from\s+(?P<ip>\S+)\s+port\s+(?P<prt>\d+)"
)
_MON_MAP = {
    "Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6,
    "Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12,
}


@dataclass
class TrafficBaseline:
    window_seconds: int
    mean_flows_per_window: float
    std_flows_per_window: float
    median_flows_per_window: float
    mean_bytes_per_window: float
    std_bytes_per_window: float
    mean_packets_per_window: float
    std_packets_per_window: float
    sample_windows: int


def _mk_id(pfx: str, key: str, ts: float) -> str:
    return hashlib.sha256(f"{pfx}:{key}:{round(ts, 3)}".encode("utf-8")).hexdigest()[:20]


def _sev(sc: float) -> str:
    if sc >= 80.0:
        return "critical"
    if sc >= 60.0:
        return "high"
    if sc >= 30.0:
        return "medium"
    return "low"


def _ev_stats(ev: NormalizedEvent) -> Tuple[int, int, bool]:
    if ev.event_type == "flow":
        ps = int(ev.details.get("pkts_toserver") or 0)
        pc = int(ev.details.get("pkts_toclient") or 0)
        bs = int(ev.details.get("bytes_toserver") or 0)
        bc = int(ev.details.get("bytes_toclient") or 0)
        return bs + bc, ps + pc, (ps > 0 and pc == 0)
    return int(ev.details.get("length") or 0), 1, False


def compute_traffic_baseline(events: Iterable[NormalizedEvent], window_seconds: int = 10) -> TrafficBaseline:
    if window_seconds < 1:
        raise ValueError("window_seconds must be >= 1")

    bkt: Dict[Tuple[str, int], Dict[str, int]] = defaultdict(lambda: {"flw": 0, "byt": 0, "pkt": 0})
    for ev in events:
        if ev.event_type not in _CONN_TYPES or not ev.src_ip:
            continue
        bid = int(ev.timestamp_epoch // window_seconds)
        row = bkt[(ev.src_ip, bid)]
        b, p, _ = _ev_stats(ev)
        row["flw"] += 1
        row["byt"] += b
        row["pkt"] += p

    if not bkt:
        return TrafficBaseline(window_seconds, 1.0, 1.0, 1.0, 500.0, 500.0, 5.0, 3.0, 0)

    fv = [float(v["flw"]) for v in bkt.values()]
    bv = [float(v["byt"]) for v in bkt.values()]
    pv = [float(v["pkt"]) for v in bkt.values()]

    return TrafficBaseline(
        window_seconds=window_seconds,
        mean_flows_per_window=statistics.mean(fv),
        std_flows_per_window=statistics.pstdev(fv) if len(fv) > 1 else 0.0,
        median_flows_per_window=statistics.median(fv),
        mean_bytes_per_window=statistics.mean(bv),
        std_bytes_per_window=statistics.pstdev(bv) if len(bv) > 1 else 0.0,
        mean_packets_per_window=statistics.mean(pv),
        std_packets_per_window=statistics.pstdev(pv) if len(pv) > 1 else 0.0,
        sample_windows=len(bkt),
    )


def parse_auth_log_lines(lines: Iterable[str], default_year: int = 2023) -> List[AuthEvent]:
    out: List[AuthEvent] = []
    for idx, raw in enumerate(lines, start=1):
        ln = raw.strip()
        if not ln:
            continue

        if ln.startswith("{"):
            try:
                rec = json.loads(ln)
            except json.JSONDecodeError:
                rec = None
            if isinstance(rec, dict):
                dt, ep, _ = normalize_timestamp(rec.get("timestamp"))
                st = str(rec.get("status", "unknown")).strip().lower()
                st = st if st in {"failed", "accepted"} else "unknown"
                eid = hashlib.sha256(f"auth:{idx}:{ln}".encode("utf-8")).hexdigest()[:20]
                out.append(
                    AuthEvent(
                        event_id=eid,
                        timestamp=dt,
                        timestamp_epoch=ep,
                        src_ip=validate_ip(rec.get("src_ip")),
                        dest_ip=validate_ip(rec.get("dest_ip")),
                        dest_port=validate_port(rec.get("dest_port")),
                        username=str(rec.get("username")) if rec.get("username") else None,
                        service=str(rec.get("service", "ssh")).lower(),
                        status=st,  # type: ignore[arg-type]
                        raw_line=ln,
                    )
                )
                continue

        m = _SSHD_RE.match(ln)
        if m:
            mon = _MON_MAP.get(m.group("mon"), 1)
            day = int(m.group("day"))
            hh, mm, ss = (int(x) for x in m.group("tm").split(":"))
            dt = datetime(default_year, mon, day, hh, mm, ss, tzinfo=timezone.utc)
            st = "failed" if m.group("out").lower() == "failed" else "accepted"
            eid = hashlib.sha256(f"sshd:{idx}:{ln}".encode("utf-8")).hexdigest()[:20]
            out.append(
                AuthEvent(
                    event_id=eid,
                    timestamp=dt,
                    timestamp_epoch=dt.timestamp(),
                    src_ip=validate_ip(m.group("ip")),
                    dest_port=22,
                    username=m.group("usr"),
                    service="ssh",
                    status=st,  # type: ignore[arg-type]
                    raw_line=ln,
                )
            )

    out.sort(key=lambda e: e.timestamp_epoch)
    return out


def detect_port_scans(events: Iterable[NormalizedEvent], config: Optional[SentinelConfig] = None) -> List[StandardAlert]:
    cfg = config or SentinelConfig()
    thr = cfg.port_scan_unique_ports_threshold
    sec = cfg.port_scan_window_seconds

    evs = [e for e in events if e.event_type in _NET_TYPES and e.src_ip and e.dest_port is not None]
    evs.sort(key=lambda e: e.timestamp_epoch)

    wins: Dict[str, Deque[NormalizedEvent]] = defaultdict(deque)
    trig: Dict[str, float] = {}
    als: List[StandardAlert] = []

    def _emit(sip: str, win: Deque[NormalizedEvent]) -> None:
        pts = sorted({int(e.dest_port) for e in win if e.dest_port is not None})
        if len(pts) < thr:
            return
        dips = sorted({e.dest_ip for e in win if e.dest_ip})
        e0, e1 = win[0], win[-1]
        sc = min(95.0, 55.0 + 2.5 * (len(pts) - thr))
        cf = min(0.96, 0.70 + 0.02 * (len(pts) - thr))
        als.append(
            StandardAlert(
                alert_id=_mk_id("pscan", sip, e1.timestamp_epoch),
                timestamp=e1.timestamp,
                timestamp_epoch=e1.timestamp_epoch,
                src_ip=sip,
                dest_ip=dips[0] if len(dips) == 1 else None,
                dest_port=None,
                proto="TCP",
                detection_method="behavioral",
                category="port_scan",
                signature="SENTINEL Behavioral Port Scan Detected",
                severity=_sev(sc),  # type: ignore[arg-type]
                raw_severity_score=round(sc, 2),
                confidence=round(cf, 3),
                description=f"Source {sip} probed {len(pts)} unique destination ports within {sec}s (threshold={thr}).",
                evidence={
                    "unique_dest_ports_count": len(pts),
                    "sample_dest_ports": pts[:30],
                    "target_ips": dips,
                    "event_count_in_window": len(win),
                    "window_seconds": sec,
                    "threshold": thr,
                    "first_seen": e0.timestamp.isoformat(),
                    "last_seen": e1.timestamp.isoformat(),
                },
                related_event_ids=[e.event_id for e in win][:50],
            )
        )

    for ev in evs:
        sip = str(ev.src_ip)
        win = wins[sip]
        if sip in trig and (ev.timestamp_epoch - trig[sip]) > sec:
            _emit(sip, win)
            win.clear()
            del trig[sip]

        win.append(ev)
        cut = ev.timestamp_epoch - sec
        while win and win[0].timestamp_epoch < cut:
            win.popleft()

        pts = {e.dest_port for e in win if e.dest_port is not None}
        if len(pts) >= thr and sip not in trig:
            trig[sip] = win[0].timestamp_epoch

    for sip in list(trig.keys()):
        _emit(sip, wins[sip])

    als.sort(key=lambda a: a.timestamp_epoch)
    return als


def detect_connection_bursts(
    events: Iterable[NormalizedEvent],
    config: Optional[SentinelConfig] = None,
    baseline: Optional[TrafficBaseline] = None,
) -> List[StandardAlert]:
    cfg = config or SentinelConfig()
    sec = cfg.connection_burst_window_seconds
    ath = cfg.connection_burst_count_threshold
    mul = cfg.connection_burst_baseline_multiplier

    evs = [e for e in events if e.event_type in _CONN_TYPES and e.src_ip]
    evs.sort(key=lambda e: e.timestamp_epoch)

    if baseline is not None and baseline.sample_windows > 0:
        base = max(1.0, baseline.median_flows_per_window)
    else:
        bkt: Dict[Tuple[str, int], int] = defaultdict(int)
        for ev in evs:
            bkt[(str(ev.src_ip), int(ev.timestamp_epoch // sec))] += 1
        base = max(1.0, float(statistics.median(bkt.values()))) if len(bkt) >= 3 else 1.0

    thr = max(float(ath), mul * base)
    wins: Dict[str, Deque[NormalizedEvent]] = defaultdict(deque)
    trig: Dict[str, float] = {}
    als: List[StandardAlert] = []

    def _emit(sip: str, win: Deque[NormalizedEvent]) -> None:
        cnt = len(win)
        if cnt < thr:
            return
        e0, e1 = win[0], win[-1]
        rat = cnt / base
        dips = sorted({e.dest_ip for e in win if e.dest_ip})
        dpts = sorted({int(e.dest_port) for e in win if e.dest_port is not None})
        sc = min(92.0, 50.0 + 1.5 * (cnt - thr))
        cf = min(0.95, 0.68 + 0.01 * (cnt - thr))
        als.append(
            StandardAlert(
                alert_id=_mk_id("cburst", sip, e1.timestamp_epoch),
                timestamp=e1.timestamp,
                timestamp_epoch=e1.timestamp_epoch,
                src_ip=sip,
                dest_ip=dips[0] if len(dips) == 1 else None,
                dest_port=dpts[0] if len(dpts) == 1 else None,
                proto=e1.proto,
                detection_method="behavioral",
                category="connection_burst",
                signature="SENTINEL Behavioral Connection Burst Detected",
                severity=_sev(sc),  # type: ignore[arg-type]
                raw_severity_score=round(sc, 2),
                confidence=round(cf, 3),
                description=f"Source {sip} initiated {cnt} connections in {sec}s ({rat:.1f}x baseline={base:.1f}/window).",
                evidence={
                    "observed_connections": cnt,
                    "baseline_rate_per_window": round(base, 2),
                    "burst_ratio": round(rat, 2),
                    "effective_threshold": round(thr, 2),
                    "window_seconds": sec,
                    "target_ips": dips,
                    "target_ports": dpts[:20],
                    "first_seen": e0.timestamp.isoformat(),
                    "last_seen": e1.timestamp.isoformat(),
                },
                related_event_ids=[e.event_id for e in win][:50],
            )
        )

    for ev in evs:
        sip = str(ev.src_ip)
        win = wins[sip]
        if sip in trig and (ev.timestamp_epoch - trig[sip]) > sec:
            _emit(sip, win)
            win.clear()
            del trig[sip]

        win.append(ev)
        cut = ev.timestamp_epoch - sec
        while win and win[0].timestamp_epoch < cut:
            win.popleft()

        if len(win) >= thr and sip not in trig:
            trig[sip] = win[0].timestamp_epoch

    for sip in list(trig.keys()):
        _emit(sip, wins[sip])

    als.sort(key=lambda a: a.timestamp_epoch)
    return als


def detect_brute_force(auth_events: Iterable[AuthEvent], config: Optional[SentinelConfig] = None) -> List[StandardAlert]:
    cfg = config or SentinelConfig()
    thr = cfg.brute_force_failed_attempts_threshold
    sec = cfg.brute_force_window_seconds

    # only count confirmed failed auth records
    fails = [e for e in auth_events if e.status == "failed" and e.src_ip]
    fails.sort(key=lambda e: e.timestamp_epoch)

    wins: Dict[str, Deque[AuthEvent]] = defaultdict(deque)
    trig: Dict[str, float] = {}
    als: List[StandardAlert] = []

    def _emit(sip: str, win: Deque[AuthEvent]) -> None:
        cnt = len(win)
        if cnt < thr:
            return
        e0, e1 = win[0], win[-1]
        usrs = sorted({e.username for e in win if e.username})
        svcs = sorted({e.service for e in win})
        dips = sorted({e.dest_ip for e in win if e.dest_ip})
        sc = min(95.0, 62.0 + 3.0 * (cnt - thr))
        cf = min(0.98, 0.78 + 0.02 * (cnt - thr))
        als.append(
            StandardAlert(
                alert_id=_mk_id("bruteforce", sip, e1.timestamp_epoch),
                timestamp=e1.timestamp,
                timestamp_epoch=e1.timestamp_epoch,
                src_ip=sip,
                dest_ip=dips[0] if len(dips) == 1 else None,
                dest_port=e1.dest_port,
                proto="TCP",
                detection_method="behavioral",
                category="brute_force",
                signature="SENTINEL Authentication Brute Force Detected",
                severity=_sev(sc),  # type: ignore[arg-type]
                raw_severity_score=round(sc, 2),
                confidence=round(cf, 3),
                description=f"Source {sip} generated {cnt} failed authentication attempts for {len(usrs)} user(s) within {sec}s.",
                evidence={
                    "failed_attempts_count": cnt,
                    "targeted_usernames": usrs[:20],
                    "services": svcs,
                    "target_ips": dips,
                    "window_seconds": sec,
                    "threshold": thr,
                    "first_seen": e0.timestamp.isoformat(),
                    "last_seen": e1.timestamp.isoformat(),
                    "sample_log_lines": [e.raw_line for e in list(win)[:3]],
                },
                related_event_ids=[e.event_id for e in win][:50],
            )
        )

    for ev in fails:
        sip = str(ev.src_ip)
        win = wins[sip]
        if sip in trig and (ev.timestamp_epoch - trig[sip]) > sec:
            _emit(sip, win)
            win.clear()
            del trig[sip]

        win.append(ev)
        cut = ev.timestamp_epoch - sec
        while win and win[0].timestamp_epoch < cut:
            win.popleft()

        if len(win) >= thr and sip not in trig:
            trig[sip] = win[0].timestamp_epoch

    for sip in list(trig.keys()):
        _emit(sip, wins[sip])

    als.sort(key=lambda a: a.timestamp_epoch)
    return als


def detect_traffic_anomalies(
    events: Iterable[NormalizedEvent],
    config: Optional[SentinelConfig] = None,
    baseline: Optional[TrafficBaseline] = None,
) -> List[StandardAlert]:
    cfg = config or SentinelConfig()
    sec = cfg.anomaly_window_seconds
    zth = cfg.anomaly_zscore_threshold
    mfl = cfg.anomaly_min_flows_threshold
    owt = cfg.anomaly_one_way_ratio_threshold

    evs = [e for e in events if e.event_type in _CONN_TYPES and e.src_ip]
    if not evs:
        return []

    base = baseline if baseline is not None else compute_traffic_baseline(evs, window_seconds=sec)

    bkt: Dict[Tuple[str, int], List[NormalizedEvent]] = defaultdict(list)
    for ev in evs:
        bkt[(str(ev.src_ip), int(ev.timestamp_epoch // sec))].append(ev)

    fsd = max(base.std_flows_per_window, 1.5)
    bsd = max(base.std_bytes_per_window, 500.0)
    als: List[StandardAlert] = []

    for (sip, bid), wevs in sorted(bkt.items(), key=lambda kv: kv[0][1]):
        fc = len(wevs)
        if fc < mfl:
            continue

        byt = pkt = owc = flc = 0
        for ev in wevs:
            b, p, ow = _ev_stats(ev)
            byt += b
            pkt += p
            if ev.event_type == "flow":
                flc += 1
                if ow:
                    owc += 1

        fz = (fc - base.mean_flows_per_window) / fsd
        bz = (byt - base.mean_bytes_per_window) / bsd
        owr = (owc / flc) if flc > 0 else 0.0

        rsn: List[str] = []
        if fz >= zth:
            rsn.append(f"flow_rate_z={fz:.2f} >= {zth}")
        if bz >= zth:
            rsn.append(f"byte_volume_z={bz:.2f} >= {zth}")
        if owr >= owt and flc >= mfl:
            rsn.append(f"one_way_flow_ratio={owr:.2f} >= {owt}")

        if not rsn:
            continue

        e1 = max(wevs, key=lambda e: e.timestamp_epoch)
        dips = sorted({e.dest_ip for e in wevs if e.dest_ip})
        mz = max(fz, bz, 0.0)
        sc = min(90.0, 40.0 + min(30.0, mz * 4.0) + (20.0 if owr >= owt else 0.0))
        cf = min(0.92, 0.60 + 0.10 * len(rsn))

        als.append(
            StandardAlert(
                alert_id=_mk_id("tanom", f"{sip}:{bid}", e1.timestamp_epoch),
                timestamp=e1.timestamp,
                timestamp_epoch=e1.timestamp_epoch,
                src_ip=sip,
                dest_ip=dips[0] if len(dips) == 1 else None,
                proto=e1.proto,
                detection_method="behavioral",
                category="traffic_anomaly",
                signature="SENTINEL Behavioral Traffic Anomaly Detected",
                severity=_sev(sc),  # type: ignore[arg-type]
                raw_severity_score=round(sc, 2),
                confidence=round(cf, 3),
                description=f"Anomalous traffic window for {sip}: {', '.join(rsn)}.",
                evidence={
                    "window_bucket": bid,
                    "window_seconds": sec,
                    "observed_flows": fc,
                    "observed_bytes": byt,
                    "observed_packets": pkt,
                    "one_way_flow_ratio": round(owr, 3),
                    "flow_zscore": round(fz, 2),
                    "bytes_zscore": round(bz, 2),
                    "baseline_mean_flows": round(base.mean_flows_per_window, 2),
                    "baseline_mean_bytes": round(base.mean_bytes_per_window, 2),
                    "baseline_sample_windows": base.sample_windows,
                    "triggered_reasons": rsn,
                    "target_ips": dips,
                },
                related_event_ids=[e.event_id for e in wevs][:50],
            )
        )

    return als


class BehavioralDetector:
    def __init__(self, config: Optional[SentinelConfig] = None) -> None:
        self.config = config or SentinelConfig()

    def analyze(
        self,
        events: Iterable[NormalizedEvent],
        auth_events: Optional[Iterable[AuthEvent]] = None,
        baseline: Optional[TrafficBaseline] = None,
    ) -> List[StandardAlert]:
        evs = list(events)
        als: List[StandardAlert] = []
        als.extend(detect_port_scans(evs, self.config))
        als.extend(detect_connection_bursts(evs, self.config, baseline=baseline))
        als.extend(detect_traffic_anomalies(evs, self.config, baseline=baseline))
        if auth_events is not None:
            als.extend(detect_brute_force(auth_events, self.config))
        als.sort(key=lambda a: a.timestamp_epoch)
        return als
