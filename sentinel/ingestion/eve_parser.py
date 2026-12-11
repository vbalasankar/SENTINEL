"""Streaming Suricata EVE JSON parser, validator, deduplicator, and normalizer."""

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

# Matches trailing timezone offset without colon, e.g., +0000 or -0530
_TZ_NO_COLON_RE = re.compile(r"([+-]\d{2})(\d{2})$")

# Maps Suricata numeric severity (1=highest) to normalized severity labels and 0-100 scores
_SURICATA_SEVERITY_MAP: Dict[int, Tuple[str, float]] = {
    1: ("high", 80.0),
    2: ("medium", 55.0),
    3: ("low", 25.0),
    4: ("low", 15.0),
}


@dataclass
class ProcessingStats:
    """Telemetry collected while streaming or processing an EVE JSON file."""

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
    """Validate and canonicalize an IPv4 or IPv6 address string."""
    if value is None or isinstance(value, bool):
        return None
    text = str(value).strip()
    if not text:
        return None
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        return None


def validate_port(value: Any) -> Optional[int]:
    """Validate a TCP/UDP port integer in the inclusive range 0..65535."""
    if value is None or isinstance(value, bool):
        return None
    try:
        port = int(value)
    except (TypeError, ValueError):
        return None
    if 0 <= port <= 65535:
        return port
    return None


def normalize_timestamp(value: Any) -> Tuple[datetime, float, bool]:
    """Normalize a Suricata/ISO/epoch timestamp into a UTC datetime and epoch float.

    Returns:
        (utc_datetime, epoch_seconds, is_valid_input)
    """
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        try:
            dt = datetime.fromtimestamp(float(value), tz=timezone.utc)
            return dt, dt.timestamp(), True
        except (OverflowError, OSError, ValueError):
            pass

    if isinstance(value, str):
        text = value.strip()
        if text:
            if text.endswith("Z"):
                text = text[:-1] + "+00:00"
            else:
                text = _TZ_NO_COLON_RE.sub(r"\1:\2", text)
            try:
                dt = datetime.fromisoformat(text)
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=timezone.utc)
                else:
                    dt = dt.astimezone(timezone.utc)
                return dt, dt.timestamp(), True
            except ValueError:
                pass

    fallback = datetime.now(timezone.utc)
    return fallback, fallback.timestamp(), False


def _extract_alert_details(record: Dict[str, Any]) -> Dict[str, Any]:
    alert = record.get("alert")
    if not isinstance(alert, dict):
        return {}
    return {
        "action": alert.get("action"),
        "gid": alert.get("gid"),
        "signature_id": alert.get("signature_id"),
        "rev": alert.get("rev"),
        "signature": alert.get("signature"),
        "category": alert.get("category"),
        "severity": alert.get("severity"),
    }


def _extract_flow_details(record: Dict[str, Any]) -> Dict[str, Any]:
    flow = record.get("flow")
    if not isinstance(flow, dict):
        return {}
    return {
        "pkts_toserver": flow.get("pkts_toserver", 0),
        "pkts_toclient": flow.get("pkts_toclient", 0),
        "bytes_toserver": flow.get("bytes_toserver", 0),
        "bytes_toclient": flow.get("bytes_toclient", 0),
        "start": flow.get("start"),
        "end": flow.get("end"),
        "age": flow.get("age"),
        "state": flow.get("state"),
        "reason": flow.get("reason"),
    }


def _extract_dns_details(record: Dict[str, Any]) -> Dict[str, Any]:
    dns = record.get("dns")
    if not isinstance(dns, dict):
        return {}
    queries = dns.get("queries")
    first_query = queries[0] if isinstance(queries, list) and queries and isinstance(queries[0], dict) else {}
    return {
        "type": dns.get("type"),
        "rrname": dns.get("rrname") or first_query.get("rrname"),
        "rrtype": dns.get("rrtype") or first_query.get("rrtype"),
        "rcode": dns.get("rcode"),
        "tx_id": dns.get("id") or dns.get("tx_id"),
    }


def _extract_http_details(record: Dict[str, Any]) -> Dict[str, Any]:
    http = record.get("http")
    if not isinstance(http, dict):
        return {}
    return {
        "hostname": http.get("hostname"),
        "url": http.get("url"),
        "http_method": http.get("http_method"),
        "status": http.get("status"),
        "http_user_agent": http.get("http_user_agent"),
        "length": http.get("length"),
    }


def _extract_tls_details(record: Dict[str, Any]) -> Dict[str, Any]:
    tls = record.get("tls")
    if not isinstance(tls, dict):
        return {}
    return {
        "sni": tls.get("sni"),
        "version": tls.get("version"),
        "subject": tls.get("subject"),
        "issuerdn": tls.get("issuerdn"),
    }


def _extract_stats_details(record: Dict[str, Any]) -> Dict[str, Any]:
    stats = record.get("stats")
    if not isinstance(stats, dict):
        return {}
    capture = stats.get("capture", {}) if isinstance(stats.get("capture"), dict) else {}
    decoder = stats.get("decoder", {}) if isinstance(stats.get("decoder"), dict) else {}
    return {
        "uptime": stats.get("uptime"),
        "kernel_packets": capture.get("kernel_packets"),
        "kernel_drops": capture.get("kernel_drops"),
        "decoder_pkts": decoder.get("pkts"),
        "decoder_bytes": decoder.get("bytes"),
    }


_DETAIL_EXTRACTORS: Dict[str, Callable[[Dict[str, Any]], Dict[str, Any]]] = {
    "alert": _extract_alert_details,
    "flow": _extract_flow_details,
    "dns": _extract_dns_details,
    "http": _extract_http_details,
    "tls": _extract_tls_details,
    "stats": _extract_stats_details,
}


class EveProcessor:
    """Streaming EVE JSON parser and normalizer with bounded LRU deduplication."""

    def __init__(self, dedup_cache_size: int = 50000) -> None:
        if dedup_cache_size < 1:
            raise ValueError("dedup_cache_size must be >= 1")
        self.dedup_cache_size = dedup_cache_size
        self._seen_ids: OrderedDict[str, None] = OrderedDict()

    def reset_dedup_cache(self) -> None:
        """Clear the bounded deduplication cache."""
        self._seen_ids.clear()

    def _is_duplicate(self, event_id: str) -> bool:
        if event_id in self._seen_ids:
            self._seen_ids.move_to_end(event_id)
            return True
        self._seen_ids[event_id] = None
        if len(self._seen_ids) > self.dedup_cache_size:
            self._seen_ids.popitem(last=False)
        return False

    @staticmethod
    def _compute_event_id(
        timestamp_epoch: float,
        event_type: str,
        src_ip: Optional[str],
        src_port: Optional[int],
        dest_ip: Optional[str],
        dest_port: Optional[int],
        proto: str,
        flow_id: Optional[int],
        signature_id: Optional[int],
        details: Dict[str, Any],
    ) -> str:
        payload = {
            "ts": round(timestamp_epoch, 6),
            "event_type": event_type,
            "src_ip": src_ip,
            "src_port": src_port,
            "dest_ip": dest_ip,
            "dest_port": dest_port,
            "proto": proto,
            "flow_id": flow_id,
            "signature_id": signature_id,
            "details": details,
        }
        canonical = json.dumps(payload, sort_keys=True, default=str)
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:24]

    def parse_record(
        self,
        record: Dict[str, Any],
        stats: Optional[ProcessingStats] = None,
    ) -> Optional[NormalizedEvent]:
        """Normalize a decoded EVE JSON object into a NormalizedEvent."""
        if not isinstance(record, dict):
            if stats is not None:
                stats.malformed_lines += 1
            return None

        warnings: List[str] = []

        raw_type = record.get("event_type")
        if isinstance(raw_type, str) and raw_type.strip():
            event_type = raw_type.strip().lower()
        else:
            event_type = "unknown"
            warnings.append("missing_event_type")

        dt, epoch, ts_valid = normalize_timestamp(record.get("timestamp"))
        if not ts_valid:
            warnings.append("missing_or_invalid_timestamp")
            if stats is not None:
                stats.missing_timestamp_count += 1

        src_ip = validate_ip(record.get("src_ip"))
        if "src_ip" in record and record["src_ip"] is not None and src_ip is None:
            warnings.append("invalid_src_ip")
            if stats is not None:
                stats.invalid_ip_count += 1

        dest_ip = validate_ip(record.get("dest_ip"))
        if "dest_ip" in record and record["dest_ip"] is not None and dest_ip is None:
            warnings.append("invalid_dest_ip")
            if stats is not None:
                stats.invalid_ip_count += 1

        src_port = validate_port(record.get("src_port"))
        if "src_port" in record and record["src_port"] is not None and src_port is None:
            warnings.append("invalid_src_port")
            if stats is not None:
                stats.invalid_port_count += 1

        dest_port = validate_port(record.get("dest_port"))
        if "dest_port" in record and record["dest_port"] is not None and dest_port is None:
            warnings.append("invalid_dest_port")
            if stats is not None:
                stats.invalid_port_count += 1

        raw_proto = record.get("proto")
        if isinstance(raw_proto, str) and raw_proto.strip():
            proto = raw_proto.strip().upper()
        elif event_type == "stats":
            proto = "INTERNAL"
        else:
            proto = "UNKNOWN"

        app_proto = record.get("app_proto")
        if isinstance(app_proto, str):
            app_proto = app_proto.strip().lower() or None
        else:
            app_proto = None

        raw_flow_id = record.get("flow_id")
        flow_id = int(raw_flow_id) if isinstance(raw_flow_id, int) and not isinstance(raw_flow_id, bool) else None

        extractor = _DETAIL_EXTRACTORS.get(event_type)
        details = extractor(record) if extractor is not None else {}

        signature = details.get("signature") if event_type == "alert" else None
        raw_sid = details.get("signature_id") if event_type == "alert" else None
        signature_id = int(raw_sid) if isinstance(raw_sid, int) and not isinstance(raw_sid, bool) else None
        category = details.get("category") if event_type == "alert" else None
        raw_sev = details.get("severity") if event_type == "alert" else None
        severity = int(raw_sev) if isinstance(raw_sev, int) and not isinstance(raw_sev, bool) else None

        event_id = self._compute_event_id(
            timestamp_epoch=epoch,
            event_type=event_type,
            src_ip=src_ip,
            src_port=src_port,
            dest_ip=dest_ip,
            dest_port=dest_port,
            proto=proto,
            flow_id=flow_id,
            signature_id=signature_id,
            details=details,
        )

        return NormalizedEvent(
            event_id=event_id,
            timestamp=dt,
            timestamp_epoch=epoch,
            event_type=event_type,
            src_ip=src_ip,
            src_port=src_port,
            dest_ip=dest_ip,
            dest_port=dest_port,
            proto=proto,
            app_proto=app_proto,
            flow_id=flow_id,
            signature=signature,
            signature_id=signature_id,
            category=category,
            severity=severity,
            details=details,
            raw_evidence=record,
            warnings=warnings,
        )

    def parse_line(
        self,
        raw_line: str,
        stats: Optional[ProcessingStats] = None,
    ) -> Optional[NormalizedEvent]:
        """Parse and normalize one raw JSONL line from an EVE file."""
        line = raw_line.strip()
        if not line:
            if stats is not None:
                stats.blank_lines += 1
            return None

        try:
            decoded = json.loads(line)
        except json.JSONDecodeError:
            if stats is not None:
                stats.malformed_lines += 1
            return None

        if not isinstance(decoded, dict):
            if stats is not None:
                stats.malformed_lines += 1
            return None

        return self.parse_record(decoded, stats=stats)

    def stream_file(
        self,
        eve_path: Path,
        deduplicate: bool = True,
        include_event_types: Optional[Set[str]] = None,
        stats: Optional[ProcessingStats] = None,
    ) -> Iterator[NormalizedEvent]:
        """Stream NormalizedEvent objects line by line from an EVE JSONL file."""
        path = Path(eve_path)
        if not path.is_file():
            raise FileNotFoundError(f"EVE JSON file not found: {path}")

        local_stats = stats if stats is not None else ProcessingStats()
        type_counter: Counter[str] = Counter()
        start_time = time.perf_counter()

        with path.open("r", encoding="utf-8", errors="replace") as handle:
            for raw_line in handle:
                local_stats.total_lines += 1
                event = self.parse_line(raw_line, stats=local_stats)
                if event is None:
                    continue

                if include_event_types and event.event_type not in include_event_types:
                    continue

                if deduplicate and self._is_duplicate(event.event_id):
                    local_stats.duplicates_skipped += 1
                    continue

                local_stats.valid_events += 1
                type_counter[event.event_type] += 1
                yield event

        local_stats.elapsed_seconds = time.perf_counter() - start_time
        local_stats.event_type_counts = dict(type_counter)

    def process_file(
        self,
        eve_path: Path,
        max_events: Optional[int] = None,
        deduplicate: bool = True,
        include_event_types: Optional[Set[str]] = None,
    ) -> Tuple[List[NormalizedEvent], ProcessingStats]:
        """Process an EVE JSONL file into bounded memory and return events + stats."""
        stats = ProcessingStats()
        if max_events is not None:
            if max_events < 1:
                raise ValueError("max_events must be >= 1 when specified")
            buffer: deque[NormalizedEvent] = deque(maxlen=max_events)
            for event in self.stream_file(
                eve_path=eve_path,
                deduplicate=deduplicate,
                include_event_types=include_event_types,
                stats=stats,
            ):
                buffer.append(event)
            return list(buffer), stats

        events = list(
            self.stream_file(
                eve_path=eve_path,
                deduplicate=deduplicate,
                include_event_types=include_event_types,
                stats=stats,
            )
        )
        return events, stats


def normalized_event_to_alert(event: NormalizedEvent) -> Optional[StandardAlert]:
    """Convert a NormalizedEvent of type 'alert' into a StandardAlert."""
    if event.event_type != "alert":
        return None

    sev_int = event.severity if event.severity is not None else 2
    sev_label, raw_score = _SURICATA_SEVERITY_MAP.get(sev_int, ("medium", 45.0))
    sig_name = event.signature or "Suricata Signature Alert"
    category = event.category or "signature-alert"

    alert_id = hashlib.sha256(f"sig:{event.event_id}".encode("utf-8")).hexdigest()[:20]

    return StandardAlert(
        alert_id=alert_id,
        timestamp=event.timestamp,
        timestamp_epoch=event.timestamp_epoch,
        src_ip=event.src_ip,
        src_port=event.src_port,
        dest_ip=event.dest_ip,
        dest_port=event.dest_port,
        proto=event.proto,
        detection_method="signature",
        category=category,
        signature=sig_name,
        signature_id=event.signature_id,
        severity=sev_label,  # type: ignore[arg-type]
        raw_severity_score=raw_score,
        confidence=0.85,
        description=f"Suricata SID {event.signature_id}: {sig_name}",
        evidence={
            "signature_id": event.signature_id,
            "suricata_severity": event.severity,
            "flow_id": event.flow_id,
            "raw_alert": event.raw_evidence.get("alert", {}),
        },
        related_event_ids=[event.event_id],
    )
