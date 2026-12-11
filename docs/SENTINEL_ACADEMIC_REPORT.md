# SENTINEL: An Intelligent Network Intrusion Detection and Threat Analysis System Using Signature-Based Detection, Behavioral Analytics and Machine Learning

---

## 1. Abstract

Traditional signature-based Network Intrusion Detection Systems (NIDS) rely on predefined packet and protocol patterns, leaving analysts with fragmented, unprioritized alert streams and limited visibility into multi-step or behavioral threats. **SENTINEL** is a lightweight, reproducible academic NIDS prototype designed to unify signature-based detection (Suricata), custom behavioral analytics, machine-learning flow classification (Random Forest on CIC-IDS2017), alert correlation, and transparent multi-factor risk scoring behind a FastAPI backend and a five-section Streamlit analyst dashboard. Built specifically for Google Colab CPU runtimes without traditional relational databases, SENTINEL uses bounded in-memory Python data structures (`deque`, `OrderedDict`, and dictionaries) with optional JSONL persistence. Rather than blindly passing Suricata logs into a CICFlowMeter-trained classifier, SENTINEL preserves a strict architectural boundary between dataset-based ML evaluation and offline PCAP analysis, explicitly accounting for missing signals in its weighted risk equation ($R = 0.35S + 0.30B + 0.25M + 0.10C$).

---

## 2. Problem Statement

Security analysts operating signature-only intrusion detection engines face three recurring operational bottlenecks:
1. **Alert Fatigue & Lack of Context:** Stateless rules fire repeatedly on raw packet bursts without grouping related events by actor, target, category, or time window.
2. **Behavioral Ambiguity:** Simple packet-rate signatures cannot distinguish a multi-port reconnaissance scan from a single-port SYN flood, nor can raw TCP connections alone verify failed authentication brute-force attempts.
3. **Opaque Prioritization:** Single-engine severity labels or raw classifier probabilities ignore operational context (such as sensitive destination ports or multi-engine corroboration) and frequently fail when one detection signal is absent.

**Research Question:**
> *"Can combining signature-based detection, behavioral analytics and machine learning improve the prioritization and interpretation of suspicious network activity compared with relying on signature alerts alone?"*

---

## 3. Objectives

1. Construct an end-to-end, reproducible NIDS pipeline runnable inside a temporary Google Colab CPU runtime with minimal local storage footprint.
2. Integrate offline Suricata rule validation and EVE JSON generation over controlled synthetic Scapy PCAP scenarios.
3. Build a streaming, resilient EVE JSON parser/normalizer supporting IP/port validation, UTC timestamp normalization, deduplication, and original evidence preservation.
4. Implement four custom behavioral detectors (Port Scan, Connection Burst, Authentication-Log Brute Force, and Statistical Traffic Anomaly) emitting standardized alerts.
5. Train and evaluate a leakage-safe Random Forest classifier (plus an unsupervised Isolation Forest baseline) on CIC-IDS2017 flow CSVs using imbalanced multi-class metrics.
6. Correlate related alerts into deduplicated incidents scored via $R = 0.35S + 0.30B + 0.25M + 0.10C$ with explicit missing-signal accounting.
7. Expose system state via FastAPI REST/WebSocket endpoints and an analyst-focused five-section Streamlit dashboard.

---

## 4. Literature Review

- **Signature-Based NIDS (Suricata / Snort):** Roesch (1999) and the Open Information Security Foundation (OISF) established rule-driven deep packet inspection and structured JSON telemetry (`EVE JSON`). While offering high interpretability and deterministic matching on known signatures, signature engines struggle with novel thresholds, cross-flow state aggregation, and alert deduplication.
- **Behavioral & Statistical Anomaly Detection:** Threshold-based port-scan heuristics, sliding-window rate monitors, and statistical deviation scoring (mean/standard-deviation z-scores against benign traffic baselines) complement signatures by capturing volumetric and structural anomalies regardless of payload signatures.
- **Machine Learning for Flow Classification (CIC-IDS2017):** Sharafaldin et al. (2018) introduced CIC-IDS2017 with 78+ bidirectional CICFlowMeter features covering benign and modern attack families. Prior literature highlights frequent pitfalls in CIC-IDS2017 studies: duplicate rows, `Infinity`/`NaN` values, leading whitespace in headers, class imbalance, and train/test leakage when splitting randomly instead of chronologically or by capture day.
- **Alert Correlation & Risk Prioritization:** Multi-source alert aggregation reduces analyst cognitive load by grouping alerts sharing `(src_ip, dest_ip, category, time_window)` into higher-level incidents ranked by composite severity and contextual risk factors.

---

## 5. Existing System Limitations

1. **Signature-Only Engines:** Produce isolated alerts per rule trigger without disambiguating scan breadth from single-port flood rate or correlating across engines.
2. **Naive ML-NIDS Integrations:** Often ignore feature mismatch between offline CICFlowMeter CSVs and live IDS JSON outputs, leading to silent feature distortion or invalid inference.
3. **Database-Heavy Architectures:** Require PostgreSQL/Elasticsearch/Docker deployments unsuitable for lightweight academic prototyping on constrained laptops or ephemeral Colab VMs.

---

## 6. Proposed Architecture

```text
CONTROLLED PCAP (Scapy)
        |
        v
SURICATA IDS (-k none -r)  --->  EVE JSON (eve.json)
                                        |
                                        v
                        EveProcessor (Stream, Validate, Dedup)
                                        |
                        +---------------+---------------+
                        |                               |
                        v                               v
             Signature Extraction             Behavioral Detectors
            (Suricata Alert -> Alert)   (Scan / Burst / Auth / Anomaly)
                        |                               |
                        +---------------+---------------+
                                        |
                                        v
                   IncidentCorrelator & Risk Scoring
                (R = 0.35S + 0.30B + 0.25M + 0.10C)
                                        |
                                        v
                SentinelStore (Bounded deque / dict / JSONL)
                                        |
                                        v
                   FastAPI REST + WebSocket (/ws/alerts)
                                        |
                                        v
                    Streamlit 5-Section Analyst Dashboard
```

**Separate ML Training Pipeline (v1 Architectural Boundary):**
```text
CIC-IDS2017 CSV -> Clean (Strip/Dedup/Inf->NaN) -> Leakage-Safe Split
-> Pipeline(MedianImputer + Balanced RandomForest) -> Evaluate (Macro-F1/FPR)
-> Joblib Export (models/random_forest.joblib) -> Validated Inference
```

*Limitation Note:* In v1, Suricata EVE JSON records do not expose the full 78-feature CICFlowMeter vector; therefore, dataset-based ML evaluation is kept independent of PCAP-to-Suricata ingestion until a dedicated bidirectional flow feature extractor is added.

---

## 7. Methodology

The system was developed incrementally across ten validated phases:
- **Phases 1–2:** Colab CPU setup, Suricata installation, Scapy synthetic traffic generation (`benign_traffic`, `syn_port_scan`, `repeated_syn`, `connection_burst`, `empty_capture`), and custom Suricata rules (`SID 9000001–9000004`).
- **Phase 3:** Pydantic v2 `NormalizedEvent`/`StandardAlert` schemas and streaming `EveProcessor` with SHA-256 LRU deduplication and `raw_evidence` retention.
- **Phase 4:** Sliding-window `detect_port_scans`, baseline-relative `detect_connection_bursts`, auth-log-only `detect_brute_force`, and z-score + one-way ratio `detect_traffic_anomalies`.
- **Phase 5:** CIC-IDS2017 normalization, duplicate/Inf removal, capture-day / within-class chronological splitting, balanced Random Forest training, Isolation Forest BENIGN-only baseline, and strict inference validation.
- **Phases 6–7:** Canonical category normalization (`IncidentCorrelator`), transparent risk scoring with explicit `missing_signals`, and thread-safe bounded `SentinelStore` with JSONL export/restore.
- **Phases 8–10:** FastAPI REST + WebSocket backend, five-section Streamlit dashboard, 12-case automated acceptance harness, and Configuration A/B/C ablation framework.

---

## 8. Technology Stack

| Layer | Technology |
|---|---|
| Language | Python 3.10+ |
| Network IDS | Suricata (offline PCAP `-r` mode) |
| Synthetic Traffic | Scapy |
| ML & Data | Pandas, NumPy, Scikit-learn, Joblib |
| Validation & API | Pydantic v2, FastAPI, Uvicorn, WebSockets |
| Visualization | Streamlit, Plotly |
| State & Persistence | `collections.deque`, `OrderedDict`, `dict`, JSONL |
| Runtime Target | Google Colab CPU |

---

## 9. Implementation Details

- **Configuration (`sentinel/core/config.py`):** Centralizes all detection windows, thresholds, correlation windows, risk weights, severity bands, and bounded deque capacities.
- **Ingestion (`sentinel/ingestion/eve_parser.py`):** Streams JSONL line-by-line, normalizes Suricata `+0000` timestamps to UTC, validates IPv4/IPv6 addresses and non-boolean ports (`0–65535`), skips malformed JSON safely, and retains raw dicts in `raw_evidence`.
- **Behavioral Engine (`sentinel/detection/behavioral.py`):** Distinguishes port scans (unique `dest_port` count) from connection bursts (connection rate vs `TrafficBaseline`) and requires actual `Failed password` / `status == "failed"` authentication logs for brute-force alerts.
- **Risk Engine (`sentinel/analytics/risk_scoring.py`):** Computes $S, B, M, C \in [0, 100]$, tracks unrun engines as `None` in `missing_signals`, renormalizes active weights over evaluated signals, and differentiates **Risk Score** (`0–100`), **Model Probability** ($P(\text{attack}\mid x)$), and **Detection Confidence** (`0–1`).

---

## 10. Dataset Description

1. **Synthetic PCAP Suite (Controlled Scapy):** Isolated RFC 1918 (`192.168.1.x`) and RFC 5737 (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) captures covering benign HTTP/HTTPS/DNS, 15-port SYN scan, 30-packet repeated SYN, 35-packet connection burst, empty PCAP, and 1,500-packet stress PCAP.
2. **Controlled Authentication Logs:** OpenSSH syslog and structured JSONL lines containing both `Accepted password` and `Failed password` events.
3. **CIC-IDS2017 CSV Subsets:** Labeled bidirectional flow exports (`BENIGN`, `PortScan`, `DoS Hulk`, etc.) with `MAX_ROWS_PER_FILE` bounding for Colab CPU memory efficiency, plus a clearly tagged synthetic CIC-schema smoke-test CSV when full CSVs are not mounted.

---

## 11. Experimental Setup

- **Execution Environment:** Google Colab Linux x86_64 CPU runtime (~12 GB RAM).
- **Automated Test Harness:** `tests/run_all_acceptance_tests.py` executes all 12 required controlled test cases and writes empirical measurements to `reports/test_results.json`.
- **Ablation Configurations (A / B / C):**
  - **Config A:** Suricata signature detection only (`include_behavioral=False`).
  - **Config B:** Suricata + Behavioral detection (`include_behavioral=True`).
  - **Config C:** Suricata + Behavioral + ML-assisted evidence score $M$ combined into weighted risk prioritization (`reports/ablation_comparison.json`).

---

## 12. Evaluation Metrics

- **Detection & Classification:** Precision, Recall, Macro F1-score, Weighted F1-score, per-class F1, Confusion Matrix, and False-Positive Rate (Benign-as-Attack FPR and One-vs-Rest FPR).
- **Systems & Operational:** Wall-clock processing time (seconds), peak traced Python memory (`tracemalloc` MB), and alert-to-incident compression ratio ($\text{alerts} / \text{incidents}$).

---

## 13. Results

> **Experimental Integrity Statement:** In accordance with academic and engineering verification standards, no synthetic or pre-filled metrics are claimed prior to executing the suite inside the target Colab Suricata runtime. Running `python tests/run_all_acceptance_tests.py` and `notebooks/06_ml_training.ipynb` in Google Colab populates:
> - `reports/test_results.json` (actual pass/fail outcomes, precision, recall, FPR, timing, peak memory, and alert compression ratio across all 12 test cases),
> - `reports/ablation_comparison.json` (actual risk scores, alert counts, incident grouping, and signal coverage across Configurations A, B, and C), and
> - `reports/ml_evaluation.json` (actual Random Forest and Isolation Forest metrics on the loaded CIC-IDS2017 subset or tagged smoke test).
>
> Any claim regarding whether Configuration C improves prioritization or detection accuracy over Configurations A and B must be grounded strictly in those measured JSON outputs.

---

## 14. Limitations

1. **CICFlowMeter vs. Suricata EVE Feature Gap:** CIC-IDS2017 models require 78+ statistical bidirectional flow features not directly emitted by Suricata EVE JSON; v1 keeps dataset ML evaluation separate from PCAP detection.
2. **Ephemeral Colab Hosting:** FastAPI and Streamlit run inside a temporary Colab container and stop when the runtime disconnects; live continuous NIC sniffing is out of scope.
3. **Bounded Memory Retention:** `deque(maxlen=...)` bounds RAM usage by evicting oldest raw events/alerts once limits are reached (mitigated for incidents via JSONL snapshots).
4. **Heuristic Thresholds & Weights:** Initial risk weights (`0.35, 0.30, 0.25, 0.10`) and severity bands (`0–29`, `30–59`, `60–79`, `80–100`) are configurable engineering baselines requiring site-specific tuning on production baselines.

---

## 15. Future Scope

1. **Unified CICFlowMeter-Compatible Feature Extractor:** Compute bidirectional flow statistics directly from PCAPs or Suricata flow records to enable live ML scoring on ingested captures.
2. **Automated Threshold Calibration:** Tune behavioral z-score and rate thresholds dynamically using long-horizon benign campus/enterprise baselines.
3. **Expanded Log Sources:** Ingest firewall, DNS resolver, and web server logs alongside `sshd` authentication logs for broader correlation.
4. **Containerized Deployment:** Package the FastAPI + Streamlit stack for persistent on-premise SOC workstation deployment when moving beyond Colab.

---

## 16. Conclusion

SENTINEL demonstrates a cohesive, modular, and academically defensible NIDS architecture combining Suricata signature rules, custom behavioral analytics, leakage-safe machine learning evaluation, deduplicated incident correlation, and transparent multi-factor risk scoring. By explicitly guarding against feature-space mismatches, unverified authentication assumptions, and fabricated missing signals, SENTINEL prioritizes interpretability and engineering rigor over opaque black-box claims.

---

## 17. References

1. Open Information Security Foundation (OISF). *Suricata User Guide — EVE JSON Output & Rule Writing*. https://docs.suricata.io/
2. Sharafaldin, I., Lashkari, A. H., & Ghorbani, A. A. (2018). *Toward Generating a New Intrusion Detection Dataset and Intrusion Traffic Characterization*. ICISSP 2018 (CIC-IDS2017).
3. Breiman, L. (2001). *Random Forests*. Machine Learning, 45(1), 5–32.
4. Liu, F. T., Ting, K. M., & Zhou, Z.-H. (2008). *Isolation Forest*. IEEE ICDM.
5. Roesch, M. (1999). *Snort: Lightweight Intrusion Detection for Networks*. USENIX LISA.
6. Biondi, P., et al. *Scapy: Packet Manipulation for Python*. https://scapy.net/
7. Pedregosa, F., et al. (2011). *Scikit-learn: Machine Learning in Python*. JMLR, 12, 2825–2830.
8. Ramírez, S. *FastAPI Documentation*. https://fastapi.tiangolo.com/
