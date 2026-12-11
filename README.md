# SENTINEL

**SENTINEL: An Intelligent Network Intrusion Detection and Threat Analysis System Using Signature-Based Detection, Behavioral Analytics and Machine Learning.**

## Implemented Phases

- **Phase 1**: Google Colab environment setup, Suricata installation, Python dependencies, project directory structure, and centralized configuration (`sentinel/core/config.py`).
- **Phase 2**: Synthetic PCAP traffic generation (`notebooks/02_traffic_generation.ipynb`), custom Suricata detection rules (`rules/sentinel.rules`), offline Suricata PCAP analysis, and EVE JSON alert extraction (`notebooks/03_suricata_detection.ipynb`, `sentinel/detection/suricata_runner.py`).
- **Phase 3**: Standardized Pydantic v2 event/alert schemas (`sentinel/core/schemas.py`), streaming EVE JSON parser/normalizer with IP/port validation, UTC timestamp normalization, bounded LRU deduplication, malformed/missing-field resilience, and preserved `raw_evidence` (`sentinel/ingestion/eve_parser.py`, `notebooks/04_event_processing.ipynb`).
- **Phase 4**: Custom behavioral detection algorithms (`sentinel/detection/behavioral.py`, `notebooks/05_behavioral_detection.ipynb`) covering port scan detection, baseline-aware connection burst detection, authentication-log brute-force detection, and statistical traffic anomaly detection.
- **Phase 5**: CIC-IDS2017 ML pipeline (`sentinel/analytics/ml_pipeline.py`, `notebooks/06_ml_training.ipynb`) covering column normalization, deduplication, Inf/NaN handling, leakage-safe splitting, balanced Random Forest training, multi-metric + FPR evaluation, optional Isolation Forest baseline, Joblib export, and invalid-feature inference checks.
- **Phase 6**: Alert correlation and transparent weighted risk scoring (`sentinel/analytics/correlator.py`, `sentinel/analytics/risk_scoring.py`, `notebooks/07_risk_correlation.ipynb`) grouping alerts into deduplicated incidents with explicit missing-signal handling.
