from __future__ import annotations

import time
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Set

from sentinel.analytics.correlator import IncidentCorrelator
from sentinel.core.config import SentinelConfig
from sentinel.core.schemas import AuthEvent, NormalizedEvent, StandardAlert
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
        self.correlator = IncidentCorrelator(config=self.config, evaluated_methods=self.evaluated_methods)

    def set_baseline_from_events(self, benign_events: Iterable[NormalizedEvent]) -> TrafficBaseline:
        self.baseline = compute_traffic_baseline(benign_events, window_seconds=self.config.anomaly_window_seconds)
        return self.baseline

    def reset(self) -> None:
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
        t0 = time.perf_counter()
        evs, st = self.eve_processor.process_file(
            eve_path=Path(eve_path),
            max_events=self.config.max_events_in_memory,
            deduplicate=True,
        )

        mths: Set[str] = set()
        als: List[StandardAlert] = []

        if include_signature:
            mths.add("signature")
            for ev in evs:
                al = normalized_event_to_alert(ev)
                if al is not None:
                    als.append(al)

        if include_behavioral:
            mths.add("behavioral")
            als.extend(self.behavioral_detector.analyze(evs, auth_events=auth_events, baseline=self.baseline))

        self.correlator.evaluated_methods = mths
        incs = self.correlator.correlate(als)

        add_ev = self.store.add_events(evs)
        add_al = self.store.add_alerts(als)
        self.store.upsert_incidents(incs)

        dt = round(time.perf_counter() - t0, 4)
        meta = {
            "source": source_name or Path(eve_path).name,
            "events_added": add_ev,
            "alerts_generated": len(als),
            "alerts_added": add_al,
            "incidents_active": len(incs),
            "malformed_lines": st.malformed_lines,
            "duplicates_skipped": st.duplicates_skipped,
            "processing_seconds": dt,
            "evaluated_methods": sorted(mths),
        }
        self.store.set_last_run_metadata(meta)
        return {**meta, "new_alerts": als, "incidents": incs}

    def process_pcap(
        self,
        pcap_path: Path,
        output_dir: Optional[Path] = None,
        include_signature: bool = True,
        include_behavioral: bool = True,
        auth_events: Optional[Iterable[AuthEvent]] = None,
    ) -> Dict[str, Any]:
        p = Path(pcap_path).resolve()
        out = output_dir or (self.config.suricata_logs_dir / p.stem)

        res = run_suricata_on_pcap(
            pcap_path=p,
            rules_file=self.config.rules_file,
            output_dir=out,
            suricata_config=self.config.suricata_config_path,
            clean_output_dir=True,
        )
        if not res.eve_json_path.is_file():
            return {
                "source": p.name,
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
            eve_path=res.eve_json_path,
            source_name=p.name,
            include_signature=include_signature,
            include_behavioral=include_behavioral,
            auth_events=auth_events,
        )

    def process_auth_logs(self, lines: Iterable[str]) -> Dict[str, Any]:
        auth = parse_auth_log_lines(lines)
        als = detect_brute_force(auth, self.config)
        self.correlator.evaluated_methods = set(self.evaluated_methods)
        incs = self.correlator.correlate(als)
        add_al = self.store.add_alerts(als)
        self.store.upsert_incidents(incs)
        return {
            "auth_events_parsed": len(auth),
            "alerts_generated": len(als),
            "alerts_added": add_al,
            "incidents_active": len(incs),
            "new_alerts": als,
            "incidents": incs,
        }
