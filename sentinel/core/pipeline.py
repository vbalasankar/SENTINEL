"""End-to-end SENTINEL processing pipeline orchestrating ingestion, detection, correlation, and storage."""

from __future__ import annotations

import time
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Set

from sentinel.analytics.correlator import IncidentCorrelator
from sentinel.core.config import SentinelConfig
from sentinel.core.schemas import AuthEvent, Incident, NormalizedEvent, StandardAlert
from sentinel.core.store import SentinelStore
from sentinel.detection.behavioral import (
    BehavioralDetector,
    TrafficBaseline,
    compute_traffic_baseline,
    detect_brute_force,
    parse_auth_log_lines,
)
from sentinel.detection.suricata_runner import run_suricata_on_pcap
from sentinel.ingestion.eve_parser import EveProcessor, normalized_event_to_alert


class SentinelPipeline:
    """Coordinates PCAP/EVE ingestion, multi-engine detection, correlation, and bounded state."""

    def __init__(
        self,
        config: Optional[SentinelConfig] = None,
        store: Optional[SentinelStore] = None,
        baseline: Optional[TrafficBaseline] = None,
        evaluated_methods: Optional[Set[str]] = None,
    ) -> None:
        self.config = config or SentinelConfig()
        self.store = store or SentinelStore(self.config)
        self.baseline = baseline
        self.evaluated_methods: Set[str] = evaluated_methods or {"signature", "behavioral"}
        self.eve_processor = EveProcessor(dedup_cache_size=max(50000, self.config.max_events_in_memory))
        self.behavioral_detector = BehavioralDetector(self.config)
        self.correlator = IncidentCorrelator(
            config=self.config,
            evaluated_methods=self.evaluated_methods,
        )

    def set_baseline_from_events(self, benign_events: Iterable[NormalizedEvent]) -> TrafficBaseline:
        """Compute and cache a benign TrafficBaseline for behavioral anomaly detection."""
        self.baseline = compute_traffic_baseline(
            benign_events,
            window_seconds=self.config.anomaly_window_seconds,
        )
        return self.baseline

    def reset(self) -> None:
        """Clear all stored events, alerts, incidents, and correlator/dedup state."""
        self.store.reset()
        self.eve_processor.reset_dedup_cache()
        self.correlator.clear()

    def process_eve_file(
        self,
        eve_path: Path,
        source_name: Optional[str] = None,
        include_signature: bool = True,
        include_behavioral: bool = True,
        auth_events: Optional[Iterable[AuthEvent]] = None,
    ) -> Dict[str, Any]:
        """Ingest an EVE JSON file through normalization, detection, correlation, and storage."""
        t0 = time.perf_counter()
        events, proc_stats = self.eve_processor.process_file(
            eve_path=Path(eve_path),
            max_events=self.config.max_events_in_memory,
            deduplicate=True,
        )

        active_methods: Set[str] = set()
        alerts: List[StandardAlert] = []

        if include_signature:
            active_methods.add("signature")
            for ev in events:
                sig_alert = normalized_event_to_alert(ev)
                if sig_alert is not None:
                    alerts.append(sig_alert)

        if include_behavioral:
            active_methods.add("behavioral")
            alerts.extend(
                self.behavioral_detector.analyze(
                    events,
                    auth_events=auth_events,
                    baseline=self.baseline,
                )
            )

        self.correlator.evaluated_methods = active_methods
        incidents = self.correlator.correlate(alerts)

        added_events = self.store.add_events(events)
        added_alerts = self.store.add_alerts(alerts)
        self.store.upsert_incidents(incidents)

        elapsed = round(time.perf_counter() - t0, 4)
        run_meta = {
            "source": source_name or Path(eve_path).name,
            "events_added": added_events,
            "alerts_generated": len(alerts),
            "alerts_added": added_alerts,
            "incidents_active": len(incidents),
            "malformed_lines": proc_stats.malformed_lines,
            "duplicates_skipped": proc_stats.duplicates_skipped,
            "processing_seconds": elapsed,
            "evaluated_methods": sorted(active_methods),
        }
        self.store.set_last_run_metadata(run_meta)
        return {
            **run_meta,
            "new_alerts": alerts,
            "incidents": incidents,
        }

    def process_pcap(
        self,
        pcap_path: Path,
        output_dir: Optional[Path] = None,
        include_signature: bool = True,
        include_behavioral: bool = True,
        auth_events: Optional[Iterable[AuthEvent]] = None,
    ) -> Dict[str, Any]:
        """Run Suricata offline on a PCAP and ingest the resulting EVE JSON into SENTINEL."""
        pcap = Path(pcap_path).resolve()
        log_dir = output_dir or (self.config.suricata_logs_dir / pcap.stem)

        suricata_res = run_suricata_on_pcap(
            pcap_path=pcap,
            rules_file=self.config.rules_file,
            output_dir=log_dir,
            suricata_config=self.config.suricata_config_path,
            clean_output_dir=True,
        )
        if not suricata_res.eve_json_path.is_file():
            return {
                "source": pcap.name,
                "events_added": 0,
                "alerts_generated": 0,
                "alerts_added": 0,
                "incidents_active": len(self.store.get_incidents()),
                "malformed_lines": 0,
                "duplicates_skipped": 0,
                "processing_seconds": 0.0,
                "evaluated_methods": sorted(self.evaluated_methods),
                "new_alerts": [],
                "incidents": self.store.get_incidents(),
            }

        return self.process_eve_file(
            eve_path=suricata_res.eve_json_path,
            source_name=pcap.name,
            include_signature=include_signature,
            include_behavioral=include_behavioral,
            auth_events=auth_events,
        )

    def process_auth_logs(self, lines: Iterable[str]) -> Dict[str, Any]:
        """Parse authentication logs, detect brute-force patterns, correlate, and store."""
        auth_events = parse_auth_log_lines(lines)
        alerts = detect_brute_force(auth_events, self.config)
        self.correlator.evaluated_methods = set(self.evaluated_methods)
        incidents = self.correlator.correlate(alerts)
        added_alerts = self.store.add_alerts(alerts)
        self.store.upsert_incidents(incidents)
        return {
            "auth_events_parsed": len(auth_events),
            "alerts_generated": len(alerts),
            "alerts_added": added_alerts,
            "incidents_active": len(incidents),
            "new_alerts": alerts,
            "incidents": incidents,
        }
