from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import time
from collections import Counter, OrderedDict, deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, Iterator, List, Optional, Set, Tuple

from sentinel.core.schemas import NormalizedEvent, StandardAlert

_TZ_RE = re.compile(r"([+-]\d{2})(\d{2})$")

_SEV_MAP: Dict[int, Tuple[str, float]] = {
    1: ("high", 80.0),
    2: ("medium", 55.0),
    3: ("low", 25.0),
    4: ("low", 15.0),
}


@dataclass
class ProcessingStats:
    total_lines: int = 0
    blank_lines: int = 0
    malformed_lines: int = 0
    duplicates_skipped: int = 0
    valid_events: int = 0
    invalid_ip_count: int = 0
    invalid_port_count: int = 0
    missing_timestamp_count: int = 0
    elapsed_seconds: float = 0.0
    event_type_counts: Dict[str, int] = field(default_factory=dict)

    @property
    def events_per_second(self) -> float:
        if self.elapsed_seconds <= 0:
            return 0.0
        return self.valid_events / self.elapsed_seconds


def validate_ip(value: Any) -> Optional[str]:
    if value is None or isinstance(value, bool):
        return None
    s = str(value).strip()
    if not s:
        return None
    try:
        return str(ipaddress.ip_address(s))
    except ValueError:
        return None


def validate_port(value: Any) -> Optional[int]:
    if value is None or isinstance(value, bool):
        return None
    try:
        p = int(value)
    except (TypeError, ValueError):
        return None
    if 0 <= p <= 65535:
        return p
    return None


def normalize_timestamp(value: Any) -> Tuple[datetime, float, bool]:
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        try:
            dt = datetime.fromtimestamp(float(value), tz=timezone.utc)
            return dt, dt.timestamp(), True
        except (OverflowError, OSError, ValueError):
            pass

    if isinstance(value, str):
        s = value.strip()
        if s:
            if s.endswith("Z"):
                s = s[:-1] + "+00:00"
            else:
                # fix +0000 style offsets for python <= 3.10
                s = _TZ_RE.sub(r"\1:\2", s)
            try:
                dt = datetime.fromisoformat(s)
                dt = dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)
                return dt, dt.timestamp(), True
            except ValueError:
                pass

    now = datetime.now(timezone.utc)
    return now, now.timestamp(), False


def _ext_alert(rec: Dict[str, Any]) -> Dict[str, Any]:
    al = rec.get("alert")
    if not isinstance(al, dict):
        return {}
    return {
        "action": al.get("action"),
        "gid": al.get("gid"),
        "signature_id": al.get("signature_id"),
        "rev": al.get("rev"),
        "signature": al.get("signature"),
        "category": al.get("category"),
        "severity": al.get("severity"),
    }


def _ext_flow(rec: Dict[str, Any]) -> Dict[str, Any]:
    fl = rec.get("flow")
    if not isinstance(fl, dict):
        return {}
    return {
        "pkts_toserver": fl.get("pkts_toserver", 0),
        "pkts_toclient": fl.get("pkts_toclient", 0),
        "bytes_toserver": fl.get("bytes_toserver", 0),
        "bytes_toclient": fl.get("bytes_toclient", 0),
        "start": fl.get("start"),
        "end": fl.get("end"),
        "age": fl.get("age"),
        "state": fl.get("state"),
        "reason": fl.get("reason"),
    }


def _ext_dns(rec: Dict[str, Any]) -> Dict[str, Any]:
    dns = rec.get("dns")
    if not isinstance(dns, dict):
        return {}
    qs = dns.get("queries")
    q0 = qs[0] if isinstance(qs, list) and qs and isinstance(qs[0], dict) else {}
    return {
        "type": dns.get("type"),
        "rrname": dns.get("rrname") or q0.get("rrname"),
        "rrtype": dns.get("rrtype") or q0.get("rrtype"),
        "rcode": dns.get("rcode"),
        "tx_id": dns.get("id") or dns.get("tx_id"),
    }


def _ext_http(rec: Dict[str, Any]) -> Dict[str, Any]:
    hp = rec.get("http")
    if not isinstance(hp, dict):
        return {}
    return {
        "hostname": hp.get("hostname"),
        "url": hp.get("url"),
        "http_method": hp.get("http_method"),
        "status": hp.get("status"),
        "http_user_agent": hp.get("http_user_agent"),
        "length": hp.get("length"),
    }


def _ext_tls(rec: Dict[str, Any]) -> Dict[str, Any]:
    tls = rec.get("tls")
    if not isinstance(tls, dict):
        return {}
    return {
        "sni": tls.get("sni"),
        "version": tls.get("version"),
        "subject": tls.get("subject"),
        "issuerdn": tls.get("issuerdn"),
    }


def _ext_stats(rec: Dict[str, Any]) -> Dict[str, Any]:
    st = rec.get("stats")
    if not isinstance(st, dict):
        return {}
    cap = st.get("capture", {}) if isinstance(st.get("capture"), dict) else {}
    dec = st.get("decoder", {}) if isinstance(st.get("decoder"), dict) else {}
    return {
        "uptime": st.get("uptime"),
        "kernel_packets": cap.get("kernel_packets"),
        "kernel_drops": cap.get("kernel_drops"),
        "decoder_pkts": dec.get("pkts"),
        "decoder_bytes": dec.get("bytes"),
    }


_EXTRACTORS: Dict[str, Callable[[Dict[str, Any]], Dict[str, Any]]] = {
    "alert": _ext_alert,
    "flow": _ext_flow,
    "dns": _ext_dns,
    "http": _ext_http,
    "tls": _ext_tls,
    "stats": _ext_stats,
}


class EveProcessor:
    def __init__(self, dedup_cache_size: int = 50000) -> None:
        if dedup_cache_size < 1:
            raise ValueError("dedup_cache_size must be >= 1")
        self.dedup_cache_size = dedup_cache_size
        self._seen: OrderedDict[str, None] = OrderedDict()

    def reset_dedup_cache(self) -> None:
        self._seen.clear()

    def _is_dup(self, eid: str) -> bool:
        if eid in self._seen:
            self._seen.move_to_end(eid)
            return True
        self._seen[eid] = None
        if len(self._seen) > self.dedup_cache_size:
            self._seen.popitem(last=False)
        return False

    @staticmethod
    def _hash_id(
        ts_ep: float,
        et: str,
        sip: Optional[str],
        spt: Optional[int],
        dip: Optional[str],
        dpt: Optional[int],
        prt: str,
        fid: Optional[int],
        sid: Optional[int],
        det: Dict[str, Any],
    ) -> str:
        obj = {
            "ts": round(ts_ep, 6),
            "event_type": et,
            "src_ip": sip,
            "src_port": spt,
            "dest_ip": dip,
            "dest_port": dpt,
            "proto": prt,
            "flow_id": fid,
            "signature_id": sid,
            "details": det,
        }
        raw = json.dumps(obj, sort_keys=True, default=str)
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:24]

    def parse_record(self, record: Dict[str, Any], stats: Optional[ProcessingStats] = None) -> Optional[NormalizedEvent]:
        if not isinstance(record, dict):
            if stats is not None:
                stats.malformed_lines += 1
            return None

        wrn: List[str] = []
        rt = record.get("event_type")
        if isinstance(rt, str) and rt.strip():
            et = rt.strip().lower()
        else:
            et = "unknown"
            wrn.append("missing_event_type")

        dt, ep, ok = normalize_timestamp(record.get("timestamp"))
        if not ok:
            wrn.append("missing_or_invalid_timestamp")
            if stats is not None:
                stats.missing_timestamp_count += 1

        sip = validate_ip(record.get("src_ip"))
        if "src_ip" in record and record["src_ip"] is not None and sip is None:
            wrn.append("invalid_src_ip")
            if stats is not None:
                stats.invalid_ip_count += 1

        dip = validate_ip(record.get("dest_ip"))
        if "dest_ip" in record and record["dest_ip"] is not None and dip is None:
            wrn.append("invalid_dest_ip")
            if stats is not None:
                stats.invalid_ip_count += 1

        spt = validate_port(record.get("src_port"))
        if "src_port" in record and record["src_port"] is not None and spt is None:
            wrn.append("invalid_src_port")
            if stats is not None:
                stats.invalid_port_count += 1

        dpt = validate_port(record.get("dest_port"))
        if "dest_port" in record and record["dest_port"] is not None and dpt is None:
            wrn.append("invalid_dest_port")
            if stats is not None:
                stats.invalid_port_count += 1

        rp = record.get("proto")
        if isinstance(rp, str) and rp.strip():
            prt = rp.strip().upper()
        elif et == "stats":
            prt = "INTERNAL"
        else:
            prt = "UNKNOWN"

        ap = record.get("app_proto")
        ap = ap.strip().lower() or None if isinstance(ap, str) else None

        rfid = record.get("flow_id")
        fid = int(rfid) if isinstance(rfid, int) and not isinstance(rfid, bool) else None

        fn = _EXTRACTORS.get(et)
        det = fn(record) if fn is not None else {}

        sig = det.get("signature") if et == "alert" else None
        rsid = det.get("signature_id") if et == "alert" else None
        sid = int(rsid) if isinstance(rsid, int) and not isinstance(rsid, bool) else None
        cat = det.get("category") if et == "alert" else None
        rsev = det.get("severity") if et == "alert" else None
        sev = int(rsev) if isinstance(rsev, int) and not isinstance(rsev, bool) else None

        eid = self._hash_id(ep, et, sip, spt, dip, dpt, prt, fid, sid, det)

        return NormalizedEvent(
            event_id=eid,
            timestamp=dt,
            timestamp_epoch=ep,
            event_type=et,
            src_ip=sip,
            src_port=spt,
            dest_ip=dip,
            dest_port=dpt,
            proto=prt,
            app_proto=ap,
            flow_id=fid,
            signature=sig,
            signature_id=sid,
            category=cat,
            severity=sev,
            details=det,
            raw_evidence=record,
            warnings=wrn,
        )

    def parse_line(self, raw_line: str, stats: Optional[ProcessingStats] = None) -> Optional[NormalizedEvent]:
        ln = raw_line.strip()
        if not ln:
            if stats is not None:
                stats.blank_lines += 1
            return None

        try:
            obj = json.loads(ln)
        except json.JSONDecodeError:
            if stats is not None:
                stats.malformed_lines += 1
            return None

        if not isinstance(obj, dict):
            if stats is not None:
                stats.malformed_lines += 1
            return None

        return self.parse_record(obj, stats=stats)

    def stream_file(
        self,
        eve_path: Path,
        deduplicate: bool = True,
        include_event_types: Optional[Set[str]] = None,
        stats: Optional[ProcessingStats] = None,
    ) -> Iterator[NormalizedEvent]:
        p = Path(eve_path)
        if not p.is_file():
            raise FileNotFoundError(f"EVE JSON file not found: {p}")

        st = stats if stats is not None else ProcessingStats()
        cnt: Counter[str] = Counter()
        t0 = time.perf_counter()

        with p.open("r", encoding="utf-8", errors="replace") as f:
            for ln in f:
                st.total_lines += 1
                ev = self.parse_line(ln, stats=st)
                if ev is None:
                    continue
                if include_event_types and ev.event_type not in include_event_types:
                    continue
                if deduplicate and self._is_dup(ev.event_id):
                    st.duplicates_skipped += 1
                    continue

                st.valid_events += 1
                cnt[ev.event_type] += 1
                yield ev

        st.elapsed_seconds = time.perf_counter() - t0
        st.event_type_counts = dict(cnt)

    def process_file(
        self,
        eve_path: Path,
        max_events: Optional[int] = None,
        deduplicate: bool = True,
        include_event_types: Optional[Set[str]] = None,
    ) -> Tuple[List[NormalizedEvent], ProcessingStats]:
        st = ProcessingStats()
        if max_events is not None:
            if max_events < 1:
                raise ValueError("max_events must be >= 1 when specified")
            buf: deque[NormalizedEvent] = deque(maxlen=max_events)
            for ev in self.stream_file(eve_path, deduplicate=deduplicate, include_event_types=include_event_types, stats=st):
                buf.append(ev)
            return list(buf), st

        evs = list(self.stream_file(eve_path, deduplicate=deduplicate, include_event_types=include_event_types, stats=st))
        return evs, st


def normalized_event_to_alert(event: NormalizedEvent) -> Optional[StandardAlert]:
    if event.event_type != "alert":
        return None

    sv_num = event.severity if event.severity is not None else 2
    sv_lbl, sc = _SEV_MAP.get(sv_num, ("medium", 45.0))
    sig = event.signature or "Suricata Signature Alert"
    cat = event.category or "signature-alert"
    aid = hashlib.sha256(f"sig:{event.event_id}".encode("utf-8")).hexdigest()[:20]

    return StandardAlert(
        alert_id=aid,
        timestamp=event.timestamp,
        timestamp_epoch=event.timestamp_epoch,
        src_ip=event.src_ip,
        src_port=event.src_port,
        dest_ip=event.dest_ip,
        dest_port=event.dest_port,
        proto=event.proto,
        detection_method="signature",
        category=cat,
        signature=sig,
        signature_id=event.signature_id,
        severity=sv_lbl,  # type: ignore[arg-type]
        raw_severity_score=sc,
        confidence=0.85,
        description=f"Suricata SID {event.signature_id}: {sig}",
        evidence={
            "signature_id": event.signature_id,
            "suricata_severity": event.severity,
            "flow_id": event.flow_id,
            "raw_alert": event.raw_evidence.get("alert", {}),
        },
        related_event_ids=[event.event_id],
    )
