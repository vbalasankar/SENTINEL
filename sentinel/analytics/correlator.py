from __future__ import annotations

import hashlib
import re
from typing import Any, Dict, Iterable, List, Optional, Set

from sentinel.analytics.risk_scoring import calculate_risk_score
from sentinel.core.config import SentinelConfig
from sentinel.core.schemas import Incident, StandardAlert

_CAT_MAP: Dict[str, str] = {
    "port_scan": "reconnaissance",
    "portscan": "reconnaissance",
    "attempted-recon": "reconnaissance",
    "attempted information leak": "reconnaissance",
    "reconnaissance": "reconnaissance",
    "connection_burst": "flood_or_anomaly",
    "traffic_anomaly": "flood_or_anomaly",
    "attempted-dos": "flood_or_anomaly",
    "attempted denial of service": "flood_or_anomaly",
    "misc-activity": "flood_or_anomaly",
    "dos": "flood_or_anomaly",
    "dos hulk": "flood_or_anomaly",
    "brute_force": "brute_force",
    "ssh-patator": "brute_force",
    "ftp-patator": "brute_force",
    "policy-violation": "policy_violation",
    "potential corporate privacy violation": "policy_violation",
}


def normalize_correlation_category(raw_category: str) -> str:
    s = raw_category.strip().lower()
    if s in _CAT_MAP:
        return _CAT_MAP[s]
    return re.sub(r"[^a-z0-9]+", "_", s).strip("_") or "uncategorized"


def _dst_ip(al: StandardAlert) -> str:
    if al.dest_ip:
        return al.dest_ip
    t = al.evidence.get("target_ips")
    if isinstance(t, list) and len(t) == 1 and isinstance(t[0], str):
        return t[0]
    if isinstance(t, list) and len(t) > 1:
        return "multiple"
    return "unknown"


def _mk_inc_id(sip: str, dip: str, cat: str, ts: float) -> str:
    h = hashlib.sha256(f"{sip}|{dip}|{cat}|{round(ts, 3)}".encode("utf-8")).hexdigest()[:12].upper()
    return f"INC-{h}"


class IncidentCorrelator:
    def __init__(
        self,
        config: Optional[SentinelConfig] = None,
        evaluated_methods: Optional[Set[str]] = None,
    ) -> None:
        self.config = config or SentinelConfig()
        self.evaluated_methods = evaluated_methods
        self._incs: Dict[str, Incident] = {}
        self._als: Dict[str, Dict[str, StandardAlert]] = {}

    @property
    def incidents(self) -> List[Incident]:
        return sorted(self._incs.values(), key=lambda i: (i.risk_score, i.last_observed_epoch), reverse=True)

    def clear(self) -> None:
        self._incs.clear()
        self._als.clear()

    def _find_match(self, sip: str, dip: str, cat: str, ts: float) -> Optional[str]:
        win = self.config.correlation_window_seconds
        best = None
        dist = float("inf")

        for iid, inc in self._incs.items():
            if (inc.src_ip or "unknown") != sip or inc.detection_category != cat:
                continue
            idst = inc.dest_ip or "unknown"
            if idst != dip and dip not in {"unknown", "multiple"} and idst not in {"unknown", "multiple"}:
                continue
            if (inc.first_observed_epoch - win) <= ts <= (inc.last_observed_epoch + win):
                d = abs(ts - inc.last_observed_epoch)
                if d < dist:
                    dist = d
                    best = iid

        return best

    def _rebuild(self, iid: str, st: str = "open", nts: Optional[List[str]] = None) -> Incident:
        amap = self._als[iid]
        als = sorted(amap.values(), key=lambda a: a.timestamp_epoch)
        a0, a1 = als[0], als[-1]

        sips = {a.src_ip for a in als if a.src_ip}
        dips = {_dst_ip(a) for a in als} - {"unknown"}
        sip = next(iter(sips)) if len(sips) == 1 else (a0.src_ip or "unknown")
        dip = next(iter(dips)) if len(dips) == 1 else ("multiple" if len(dips) > 1 else "unknown")

        cat = normalize_correlation_category(a0.category)
        mths = sorted({a.detection_method for a in als})
        rb = calculate_risk_score(als, evaluated_methods=self.evaluated_methods, config=self.config)

        evd: Dict[str, Any] = {
            "alert_count": len(als),
            "signatures": sorted({a.signature for a in als}),
            "signature_ids": sorted({a.signature_id for a in als if a.signature_id is not None}),
            "raw_categories": sorted({a.category for a in als}),
            "alert_evidence_samples": [
                {
                    "alert_id": a.alert_id,
                    "method": a.detection_method,
                    "signature": a.signature,
                    "score": a.raw_severity_score,
                    "confidence": a.confidence,
                    "evidence": a.evidence,
                }
                for a in als[:10]
            ],
        }

        inc = Incident(
            incident_id=iid,
            src_ip=sip,
            dest_ip=dip,
            detection_category=cat,
            related_alert_ids=[a.alert_id for a in als],
            detection_methods=mths,
            evidence=evd,
            first_observed=a0.timestamp,
            first_observed_epoch=a0.timestamp_epoch,
            last_observed=a1.timestamp,
            last_observed_epoch=a1.timestamp_epoch,
            risk_score=rb.final_risk_score,
            risk_breakdown=rb,
            severity=rb.severity,
            status=st,  # type: ignore[arg-type]
            notes=list(nts or []),
        )
        self._incs[iid] = inc
        return inc

    def correlate(self, alerts: Iterable[StandardAlert]) -> List[Incident]:
        for al in sorted(alerts, key=lambda a: a.timestamp_epoch):
            sip = al.src_ip or "unknown"
            dip = _dst_ip(al)
            cat = normalize_correlation_category(al.category)

            mid = self._find_match(sip, dip, cat, al.timestamp_epoch)
            if mid is None:
                mid = _mk_inc_id(sip, dip, cat, al.timestamp_epoch)
                self._als.setdefault(mid, {})
                st, nts = "open", []
            else:
                cur = self._incs[mid]
                st, nts = cur.status, cur.notes

            self._als[mid][al.alert_id] = al
            self._rebuild(mid, st=st, nts=nts)

        return self.incidents
