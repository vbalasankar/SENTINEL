"""Alert correlation and incident grouping engine for SENTINEL (Phase 6)."""

from __future__ import annotations

import hashlib
import re
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

from sentinel.analytics.risk_scoring import calculate_risk_score
from sentinel.core.config import SentinelConfig
from sentinel.core.schemas import Incident, StandardAlert

_CATEGORY_CANONICAL_MAP: Dict[str, str] = {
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
    """Map Suricata classtypes, behavioral categories, and ML labels to canonical categories."""
    cleaned = raw_category.strip().lower()
    if cleaned in _CATEGORY_CANONICAL_MAP:
        return _CATEGORY_CANONICAL_MAP[cleaned]
    snake = re.sub(r"[^a-z0-9]+", "_", cleaned).strip("_")
    return snake or "uncategorized"


def _resolve_dest_ip(alert: StandardAlert) -> str:
    if alert.dest_ip:
        return alert.dest_ip
    target_ips = alert.evidence.get("target_ips")
    if isinstance(target_ips, list) and len(target_ips) == 1 and isinstance(target_ips[0], str):
        return target_ips[0]
    if isinstance(target_ips, list) and len(target_ips) > 1:
        return "multiple"
    return "unknown"


def _make_incident_id(src_ip: str, dest_ip: str, category: str, anchor_epoch: float) -> str:
    seed = f"{src_ip}|{dest_ip}|{category}|{round(anchor_epoch, 3)}"
    return "INC-" + hashlib.sha256(seed.encode("utf-8")).hexdigest()[:12].upper()


class IncidentCorrelator:
    """Groups related StandardAlert objects into deduplicated Incidents."""

    def __init__(
        self,
        config: Optional[SentinelConfig] = None,
        evaluated_methods: Optional[Set[str]] = None,
    ) -> None:
        self.config = config or SentinelConfig()
        self.evaluated_methods = evaluated_methods
        self._incidents: Dict[str, Incident] = {}
        self._alerts_by_incident: Dict[str, Dict[str, StandardAlert]] = {}

    @property
    def incidents(self) -> List[Incident]:
        return sorted(
            self._incidents.values(),
            key=lambda inc: (inc.risk_score, inc.last_observed_epoch),
            reverse=True,
        )

    def clear(self) -> None:
        self._incidents.clear()
        self._alerts_by_incident.clear()

    def _find_matching_incident_id(
        self,
        src_ip: str,
        dest_ip: str,
        category: str,
        ts_epoch: float,
    ) -> Optional[str]:
        window = self.config.correlation_window_seconds
        best_id: Optional[str] = None
        best_distance = float("inf")

        for inc_id, inc in self._incidents.items():
            if (inc.src_ip or "unknown") != src_ip:
                continue
            if inc.detection_category != category:
                continue
            inc_dest = inc.dest_ip or "unknown"
            if inc_dest != dest_ip and dest_ip not in {"unknown", "multiple"} and inc_dest not in {"unknown", "multiple"}:
                continue

            # Check whether alert falls within correlation window of existing incident span
            if (inc.first_observed_epoch - window) <= ts_epoch <= (inc.last_observed_epoch + window):
                dist = abs(ts_epoch - inc.last_observed_epoch)
                if dist < best_distance:
                    best_distance = dist
                    best_id = inc_id

        return best_id

    def _rebuild_incident(self, inc_id: str, existing_status: str = "open", existing_notes: Optional[List[str]] = None) -> Incident:
        alert_map = self._alerts_by_incident[inc_id]
        alerts = sorted(alert_map.values(), key=lambda a: a.timestamp_epoch)
        first_alert = alerts[0]
        last_alert = alerts[-1]

        src_ips = {a.src_ip for a in alerts if a.src_ip}
        dest_ips = {_resolve_dest_ip(a) for a in alerts} - {"unknown"}
        src_ip = next(iter(src_ips)) if len(src_ips) == 1 else (first_alert.src_ip or "unknown")
        if len(dest_ips) == 1:
            dest_ip = next(iter(dest_ips))
        elif len(dest_ips) > 1:
            dest_ip = "multiple"
        else:
            dest_ip = "unknown"

        category = normalize_correlation_category(first_alert.category)
        methods = sorted({a.detection_method for a in alerts})
        breakdown = calculate_risk_score(
            alerts,
            evaluated_methods=self.evaluated_methods,
            config=self.config,
        )

        evidence: Dict[str, Any] = {
            "alert_count": len(alerts),
            "signatures": sorted({a.signature for a in alerts}),
            "signature_ids": sorted({a.signature_id for a in alerts if a.signature_id is not None}),
            "raw_categories": sorted({a.category for a in alerts}),
            "alert_evidence_samples": [
                {
                    "alert_id": a.alert_id,
                    "method": a.detection_method,
                    "signature": a.signature,
                    "score": a.raw_severity_score,
                    "confidence": a.confidence,
                    "evidence": a.evidence,
                }
                for a in alerts[:10]
            ],
        }

        inc = Incident(
            incident_id=inc_id,
            src_ip=src_ip,
            dest_ip=dest_ip,
            detection_category=category,
            related_alert_ids=[a.alert_id for a in alerts],
            detection_methods=methods,
            evidence=evidence,
            first_observed=first_alert.timestamp,
            first_observed_epoch=first_alert.timestamp_epoch,
            last_observed=last_alert.timestamp,
            last_observed_epoch=last_alert.timestamp_epoch,
            risk_score=breakdown.final_risk_score,
            risk_breakdown=breakdown,
            severity=breakdown.severity,
            status=existing_status,  # type: ignore[arg-type]
            notes=list(existing_notes or []),
        )
        self._incidents[inc_id] = inc
        return inc

    def correlate(self, alerts: Iterable[StandardAlert]) -> List[Incident]:
        """Ingest alerts, group into deduplicated incidents, and return sorted incidents."""
        sorted_alerts = sorted(alerts, key=lambda a: a.timestamp_epoch)

        for alert in sorted_alerts:
            src_ip = alert.src_ip or "unknown"
            dest_ip = _resolve_dest_ip(alert)
            category = normalize_correlation_category(alert.category)

            match_id = self._find_matching_incident_id(
                src_ip=src_ip,
                dest_ip=dest_ip,
                category=category,
                ts_epoch=alert.timestamp_epoch,
            )

            if match_id is None:
                match_id = _make_incident_id(src_ip, dest_ip, category, alert.timestamp_epoch)
                if match_id not in self._alerts_by_incident:
                    self._alerts_by_incident[match_id] = {}
                existing_status = "open"
                existing_notes: List[str] = []
            else:
                existing_inc = self._incidents[match_id]
                existing_status = existing_inc.status
                existing_notes = existing_inc.notes

            # Deduplicate by alert_id
            self._alerts_by_incident[match_id][alert.alert_id] = alert
            self._rebuild_incident(
                match_id,
                existing_status=existing_status,
                existing_notes=existing_notes,
            )

        return self.incidents
