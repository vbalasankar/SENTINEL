"""Bounded in-memory event, alert, and incident management with JSONL persistence (Phase 7).

Replaces traditional databases with bounded Python collections:
- deque(maxlen=...) for recent NormalizedEvent records
- deque(maxlen=...) for recent StandardAlert objects
- dictionary for deduplicated Incident objects (with bounded capacity)
- JSONL export/restore for persistent incident history
"""

from __future__ import annotations

import json
import threading
from collections import Counter, OrderedDict, deque
from pathlib import Path
from typing import Any, Deque, Dict, Iterable, List, Literal, Optional

from sentinel.core.config import SentinelConfig
from sentinel.core.schemas import Incident, NormalizedEvent, StandardAlert


class SentinelStore:
    """Thread-safe bounded in-memory state store for SENTINEL."""

    def __init__(self, config: Optional[SentinelConfig] = None) -> None:
        self.config = config or SentinelConfig()
        self._lock = threading.RLock()

        self._events: Deque[NormalizedEvent] = deque(maxlen=self.config.max_events_in_memory)
        self._alerts: Deque[StandardAlert] = deque(maxlen=self.config.max_alerts_in_memory)
        self._incidents: Dict[str, Incident] = {}

        # Bounded dedup indices matching deque capacities to prevent unbounded ID growth
        self._event_ids: OrderedDict[str, None] = OrderedDict()
        self._alert_ids: OrderedDict[str, None] = OrderedDict()

        # Lightweight incremental traffic telemetry counters
        self._total_events_ingested: int = 0
        self._total_flows_processed: int = 0
        self._total_bytes_observed: int = 0
        self._protocol_counts: Counter[str] = Counter()
        self._event_type_counts: Counter[str] = Counter()
        self._src_ip_counts: Counter[str] = Counter()
        self._dest_ip_counts: Counter[str] = Counter()
        self._last_run_metadata: Dict[str, Any] = {}

    def _track_bounded_id(self, cache: OrderedDict[str, None], key: str, max_size: int) -> bool:
        """Return True if key is new; False if already tracked. Maintains bounded LRU size."""
        if key in cache:
            cache.move_to_end(key)
            return False
        cache[key] = None
        if len(cache) > max_size:
            cache.popitem(last=False)
        return True

    def add_events(self, events: Iterable[NormalizedEvent]) -> int:
        """Add unique NormalizedEvent items into the bounded event deque."""
        added = 0
        with self._lock:
            for ev in events:
                if not self._track_bounded_id(self._event_ids, ev.event_id, self.config.max_events_in_memory):
                    continue
                self._events.append(ev)
                self._total_events_ingested += 1
                self._event_type_counts[ev.event_type] += 1
                if ev.proto and ev.proto not in {"UNKNOWN", "INTERNAL"}:
                    self._protocol_counts[ev.proto] += 1
                if ev.src_ip:
                    self._src_ip_counts[ev.src_ip] += 1
                if ev.dest_ip:
                    self._dest_ip_counts[ev.dest_ip] += 1
                if ev.event_type == "flow":
                    self._total_flows_processed += 1
                    self._total_bytes_observed += int(ev.details.get("bytes_toserver") or 0) + int(
                        ev.details.get("bytes_toclient") or 0
                    )
                added += 1
        return added

    def add_alerts(self, alerts: Iterable[StandardAlert]) -> int:
        """Add unique StandardAlert items into the bounded alert deque."""
        added = 0
        with self._lock:
            for alert in alerts:
                if not self._track_bounded_id(self._alert_ids, alert.alert_id, self.config.max_alerts_in_memory):
                    continue
                self._alerts.append(alert)
                added += 1
        return added

    def upsert_incidents(self, incidents: Iterable[Incident]) -> int:
        """Insert or update correlated Incident objects with bounded capacity enforcement."""
        updated = 0
        with self._lock:
            for inc in incidents:
                self._incidents[inc.incident_id] = inc
                updated += 1

            max_inc = self.config.max_incidents_in_memory
            while len(self._incidents) > max_inc:
                # Prefer evicting oldest resolved/false_positive incidents first, then oldest overall
                closed = [
                    i for i in self._incidents.values()
                    if i.status in {"resolved", "false_positive"}
                ]
                pool = closed if closed else list(self._incidents.values())
                evict_target = min(pool, key=lambda i: i.last_observed_epoch)
                del self._incidents[evict_target.incident_id]
        return updated

    def set_last_run_metadata(self, metadata: Dict[str, Any]) -> None:
        with self._lock:
            self._last_run_metadata = dict(metadata)

    def get_events(
        self,
        limit: int = 100,
        event_type: Optional[str] = None,
    ) -> List[NormalizedEvent]:
        with self._lock:
            items = list(self._events)
        if event_type:
            et = event_type.strip().lower()
            items = [e for e in items if e.event_type == et]
        items.sort(key=lambda e: e.timestamp_epoch, reverse=True)
        return items[:limit]

    def get_alerts(
        self,
        limit: int = 100,
        severity: Optional[str] = None,
        detection_method: Optional[str] = None,
        src_ip: Optional[str] = None,
    ) -> List[StandardAlert]:
        with self._lock:
            items = list(self._alerts)
        if severity:
            sev = severity.strip().lower()
            items = [a for a in items if a.severity == sev]
        if detection_method:
            dm = detection_method.strip().lower()
            items = [a for a in items if a.detection_method == dm]
        if src_ip:
            items = [a for a in items if a.src_ip == src_ip]
        items.sort(key=lambda a: a.timestamp_epoch, reverse=True)
        return items[:limit]

    def get_alert_by_id(self, alert_id: str) -> Optional[StandardAlert]:
        with self._lock:
            for alert in self._alerts:
                if alert.alert_id == alert_id:
                    return alert
        return None

    def get_incidents(
        self,
        limit: int = 100,
        severity: Optional[str] = None,
        status: Optional[str] = None,
    ) -> List[Incident]:
        with self._lock:
            items = list(self._incidents.values())
        if severity:
            sev = severity.strip().lower()
            items = [i for i in items if i.severity == sev]
        if status:
            st = status.strip().lower()
            items = [i for i in items if i.status == st]
        items.sort(key=lambda i: (i.risk_score, i.last_observed_epoch), reverse=True)
        return items[:limit]

    def get_incident_by_id(self, incident_id: str) -> Optional[Incident]:
        with self._lock:
            return self._incidents.get(incident_id)

    def update_incident(
        self,
        incident_id: str,
        status: Optional[Literal["open", "investigating", "resolved", "false_positive"]] = None,
        note: Optional[str] = None,
    ) -> Optional[Incident]:
        """Update an incident's triage status and/or append an analyst investigation note."""
        with self._lock:
            inc = self._incidents.get(incident_id)
            if inc is None:
                return None
            new_notes = list(inc.notes)
            if note and note.strip():
                new_notes.append(note.strip())
            updated = inc.model_copy(
                update={
                    "status": status if status is not None else inc.status,
                    "notes": new_notes,
                }
            )
            self._incidents[incident_id] = updated
            return updated

    def get_summary(self) -> Dict[str, Any]:
        """Return high-level security overview metrics."""
        with self._lock:
            incidents = list(self._incidents.values())
            alerts = list(self._alerts)
            active = sum(1 for i in incidents if i.status in {"open", "investigating"})
            high_risk = sum(1 for i in incidents if i.severity in {"high", "critical"})
            return {
                "total_events_ingested": self._total_events_ingested,
                "events_in_memory": len(self._events),
                "total_flows_processed": self._total_flows_processed,
                "total_alerts": len(alerts),
                "total_incidents": len(incidents),
                "active_incidents": active,
                "high_risk_incidents": high_risk,
                "memory_limits": {
                    "max_events": self.config.max_events_in_memory,
                    "max_alerts": self.config.max_alerts_in_memory,
                    "max_incidents": self.config.max_incidents_in_memory,
                },
                "last_run": dict(self._last_run_metadata),
            }

    def get_detection_analytics(self) -> Dict[str, Any]:
        """Return breakdown of alerts and incidents by method, severity, and category."""
        with self._lock:
            alerts = list(self._alerts)
            incidents = list(self._incidents.values())

        return {
            "alerts_by_method": dict(Counter(a.detection_method for a in alerts)),
            "alerts_by_severity": dict(Counter(a.severity for a in alerts)),
            "alerts_by_category": dict(Counter(a.category for a in alerts)),
            "incidents_by_severity": dict(Counter(i.severity for i in incidents)),
            "incidents_by_status": dict(Counter(i.status for i in incidents)),
            "incidents_by_category": dict(Counter(i.detection_category for i in incidents)),
        }

    def get_traffic_stats(self, top_n: int = 10) -> Dict[str, Any]:
        """Return traffic volume, protocol distribution, and top talkers."""
        with self._lock:
            return {
                "total_events_ingested": self._total_events_ingested,
                "total_flows_processed": self._total_flows_processed,
                "total_bytes_observed": self._total_bytes_observed,
                "event_type_distribution": dict(self._event_type_counts),
                "protocol_distribution": dict(self._protocol_counts),
                "top_source_ips": [
                    {"ip": ip, "events": count}
                    for ip, count in self._src_ip_counts.most_common(top_n)
                ],
                "top_destination_ips": [
                    {"ip": ip, "events": count}
                    for ip, count in self._dest_ip_counts.most_common(top_n)
                ],
            }

    def export_incidents_jsonl(self, output_path: Path, append: bool = False) -> Path:
        """Persist current incidents to a JSONL file.

        Defaults to snapshot overwrite (append=False) to prevent uncontrolled log growth.
        """
        path = Path(output_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        mode = "a" if append else "w"
        with self._lock:
            items = self.get_incidents(limit=self.config.max_incidents_in_memory)
        with path.open(mode, encoding="utf-8") as handle:
            for inc in items:
                handle.write(inc.model_dump_json() + "\n")
        return path

    def restore_incidents_jsonl(self, input_path: Path) -> int:
        """Restore deduplicated incidents from a JSONL file into memory."""
        path = Path(input_path)
        if not path.is_file():
            raise FileNotFoundError(f"Incident history JSONL not found: {path}")

        restored: List[Incident] = []
        with path.open("r", encoding="utf-8") as handle:
            for raw_line in handle:
                line = raw_line.strip()
                if not line:
                    continue
                try:
                    data = json.loads(line)
                    restored.append(Incident.model_validate(data))
                except Exception:
                    continue

        return self.upsert_incidents(restored)

    def reset(self) -> None:
        """Clear all bounded collections, counters, and deduplication caches."""
        with self._lock:
            self._events.clear()
            self._alerts.clear()
            self._incidents.clear()
            self._event_ids.clear()
            self._alert_ids.clear()
            self._total_events_ingested = 0
            self._total_flows_processed = 0
            self._total_bytes_observed = 0
            self._protocol_counts.clear()
            self._event_type_counts.clear()
            self._src_ip_counts.clear()
            self._dest_ip_counts.clear()
            self._last_run_metadata.clear()
