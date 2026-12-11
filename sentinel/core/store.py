from __future__ import annotations

import json
import threading
from collections import Counter, OrderedDict, deque
from pathlib import Path
from typing import Any, Deque, Dict, Iterable, List, Literal, Optional

from sentinel.core.config import SentinelConfig
from sentinel.core.schemas import Incident, NormalizedEvent, StandardAlert


class SentinelStore:
    def __init__(self, config: Optional[SentinelConfig] = None) -> None:
        self.config = config or SentinelConfig()
        self._lck = threading.RLock()

        self._evs: Deque[NormalizedEvent] = deque(maxlen=self.config.max_events_in_memory)
        self._als: Deque[StandardAlert] = deque(maxlen=self.config.max_alerts_in_memory)
        self._incs: Dict[str, Incident] = {}

        self._ev_ids: OrderedDict[str, None] = OrderedDict()
        self._al_ids: OrderedDict[str, None] = OrderedDict()

        self._tot_evs = 0
        self._tot_flw = 0
        self._tot_byt = 0
        self._prt_cnt: Counter[str] = Counter()
        self._et_cnt: Counter[str] = Counter()
        self._src_cnt: Counter[str] = Counter()
        self._dst_cnt: Counter[str] = Counter()
        self._last: Dict[str, Any] = {}

    def _seen(self, cache: OrderedDict[str, None], key: str, cap: int) -> bool:
        if key in cache:
            cache.move_to_end(key)
            return False
        cache[key] = None
        if len(cache) > cap:
            cache.popitem(last=False)
        return True

    def add_events(self, events: Iterable[NormalizedEvent]) -> int:
        cnt = 0
        with self._lck:
            for ev in events:
                if not self._seen(self._ev_ids, ev.event_id, self.config.max_events_in_memory):
                    continue
                self._evs.append(ev)
                self._tot_evs += 1
                self._et_cnt[ev.event_type] += 1
                if ev.proto and ev.proto not in {"UNKNOWN", "INTERNAL"}:
                    self._prt_cnt[ev.proto] += 1
                if ev.src_ip:
                    self._src_cnt[ev.src_ip] += 1
                if ev.dest_ip:
                    self._dst_cnt[ev.dest_ip] += 1
                if ev.event_type == "flow":
                    self._tot_flw += 1
                    self._tot_byt += int(ev.details.get("bytes_toserver") or 0) + int(
                        ev.details.get("bytes_toclient") or 0
                    )
                cnt += 1
        return cnt

    def add_alerts(self, alerts: Iterable[StandardAlert]) -> int:
        cnt = 0
        with self._lck:
            for al in alerts:
                if not self._seen(self._al_ids, al.alert_id, self.config.max_alerts_in_memory):
                    continue
                self._als.append(al)
                cnt += 1
        return cnt

    def upsert_incidents(self, incidents: Iterable[Incident]) -> int:
        cnt = 0
        with self._lck:
            for inc in incidents:
                self._incs[inc.incident_id] = inc
                cnt += 1

            cap = self.config.max_incidents_in_memory
            while len(self._incs) > cap:
                # drop closed ones first before active incidents
                done = [i for i in self._incs.values() if i.status in {"resolved", "false_positive"}]
                pool = done if done else list(self._incs.values())
                old = min(pool, key=lambda i: i.last_observed_epoch)
                del self._incs[old.incident_id]
        return cnt

    def set_last_run_metadata(self, metadata: Dict[str, Any]) -> None:
        with self._lck:
            self._last = dict(metadata)

    def get_events(self, limit: int = 100, event_type: Optional[str] = None) -> List[NormalizedEvent]:
        with self._lck:
            res = list(self._evs)
        if event_type:
            et = event_type.strip().lower()
            res = [e for e in res if e.event_type == et]
        res.sort(key=lambda e: e.timestamp_epoch, reverse=True)
        return res[:limit]

    def get_alerts(
        self,
        limit: int = 100,
        severity: Optional[str] = None,
        detection_method: Optional[str] = None,
        src_ip: Optional[str] = None,
    ) -> List[StandardAlert]:
        with self._lck:
            res = list(self._als)
        if severity:
            sv = severity.strip().lower()
            res = [a for a in res if a.severity == sv]
        if detection_method:
            dm = detection_method.strip().lower()
            res = [a for a in res if a.detection_method == dm]
        if src_ip:
            res = [a for a in res if a.src_ip == src_ip]
        res.sort(key=lambda a: a.timestamp_epoch, reverse=True)
        return res[:limit]

    def get_alert_by_id(self, alert_id: str) -> Optional[StandardAlert]:
        with self._lck:
            for al in self._als:
                if al.alert_id == alert_id:
                    return al
        return None

    def get_incidents(
        self,
        limit: int = 100,
        severity: Optional[str] = None,
        status: Optional[str] = None,
    ) -> List[Incident]:
        with self._lck:
            res = list(self._incs.values())
        if severity:
            sv = severity.strip().lower()
            res = [i for i in res if i.severity == sv]
        if status:
            st = status.strip().lower()
            res = [i for i in res if i.status == st]
        res.sort(key=lambda i: (i.risk_score, i.last_observed_epoch), reverse=True)
        return res[:limit]

    def get_incident_by_id(self, incident_id: str) -> Optional[Incident]:
        with self._lck:
            return self._incs.get(incident_id)

    def update_incident(
        self,
        incident_id: str,
        status: Optional[Literal["open", "investigating", "resolved", "false_positive"]] = None,
        note: Optional[str] = None,
    ) -> Optional[Incident]:
        with self._lck:
            inc = self._incs.get(incident_id)
            if inc is None:
                return None
            nts = list(inc.notes)
            if note and note.strip():
                nts.append(note.strip())
            upd = inc.model_copy(
                update={
                    "status": status if status is not None else inc.status,
                    "notes": nts,
                }
            )
            self._incs[incident_id] = upd
            return upd

    def get_summary(self) -> Dict[str, Any]:
        with self._lck:
            incs = list(self._incs.values())
            als = list(self._als)
            act = sum(1 for i in incs if i.status in {"open", "investigating"})
            hi = sum(1 for i in incs if i.severity in {"high", "critical"})
            return {
                "total_events_ingested": self._tot_evs,
                "events_in_memory": len(self._evs),
                "total_flows_processed": self._tot_flw,
                "total_alerts": len(als),
                "total_incidents": len(incs),
                "active_incidents": act,
                "high_risk_incidents": hi,
                "memory_limits": {
                    "max_events": self.config.max_events_in_memory,
                    "max_alerts": self.config.max_alerts_in_memory,
                    "max_incidents": self.config.max_incidents_in_memory,
                },
                "last_run": dict(self._last),
            }

    def get_detection_analytics(self) -> Dict[str, Any]:
        with self._lck:
            als = list(self._als)
            incs = list(self._incs.values())
        return {
            "alerts_by_method": dict(Counter(a.detection_method for a in als)),
            "alerts_by_severity": dict(Counter(a.severity for a in als)),
            "alerts_by_category": dict(Counter(a.category for a in als)),
            "incidents_by_severity": dict(Counter(i.severity for i in incs)),
            "incidents_by_status": dict(Counter(i.status for i in incs)),
            "incidents_by_category": dict(Counter(i.detection_category for i in incs)),
        }

    def get_traffic_stats(self, top_n: int = 10) -> Dict[str, Any]:
        with self._lck:
            return {
                "total_events_ingested": self._tot_evs,
                "total_flows_processed": self._tot_flw,
                "total_bytes_observed": self._tot_byt,
                "event_type_distribution": dict(self._et_cnt),
                "protocol_distribution": dict(self._prt_cnt),
                "top_source_ips": [{"ip": ip, "events": cnt} for ip, cnt in self._src_cnt.most_common(top_n)],
                "top_destination_ips": [{"ip": ip, "events": cnt} for ip, cnt in self._dst_cnt.most_common(top_n)],
            }

    def export_incidents_jsonl(self, output_path: Path, append: bool = False) -> Path:
        p = Path(output_path)
        p.parent.mkdir(parents=True, exist_ok=True)
        mode = "a" if append else "w"
        with self._lck:
            incs = self.get_incidents(limit=self.config.max_incidents_in_memory)
        with p.open(mode, encoding="utf-8") as f:
            for inc in incs:
                f.write(inc.model_dump_json() + "\n")
        return p

    def restore_incidents_jsonl(self, input_path: Path) -> int:
        p = Path(input_path)
        if not p.is_file():
            raise FileNotFoundError(f"Incident history JSONL not found: {p}")
        out: List[Incident] = []
        with p.open("r", encoding="utf-8") as f:
            for raw in f:
                ln = raw.strip()
                if not ln:
                    continue
                try:
                    out.append(Incident.model_validate(json.loads(ln)))
                except Exception:
                    continue
        return self.upsert_incidents(out)

    def reset(self) -> None:
        with self._lck:
            self._evs.clear()
            self._als.clear()
            self._incs.clear()
            self._ev_ids.clear()
            self._al_ids.clear()
            self._tot_evs = 0
            self._tot_flw = 0
            self._tot_byt = 0
            self._prt_cnt.clear()
            self._et_cnt.clear()
            self._src_cnt.clear()
            self._dst_cnt.clear()
            self._last.clear()
