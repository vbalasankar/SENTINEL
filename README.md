# SENTINEL

**SENTINEL: An Intelligent Network Intrusion Detection and Threat Analysis System Using Signature-Based Detection, Behavioral Analytics and Machine Learning.**

## Project Architecture & Features

- **Signature-Based Detection:** Offline Suricata IDS (`-k none -r`) with custom rules (`rules/sentinel.rules`, SIDs `9000001–9000004`) generating `eve.json`.
- **Streaming Event Ingestion:** Resilient EVE JSON parser (`sentinel/ingestion/eve_parser.py`) with IPv4/IPv6 and port validation, UTC timestamp normalization, bounded LRU SHA-256 deduplication, malformed JSON handling, and raw evidence preservation.
- **Custom Behavioral Detection:** Sliding-window port scan detection, baseline-aware connection burst detection, verified auth-log brute-force detection, and statistical traffic anomaly detection (`sentinel/detection/behavioral.py`).
- **Machine Learning Pipeline:** CIC-IDS2017 preprocessing, leakage-safe splitting, balanced Random Forest training, multi-metric + FPR evaluation, optional Isolation Forest baseline, Joblib export, and strict invalid-feature inference checks (`sentinel/analytics/ml_pipeline.py`). *(Kept separate from Suricata EVE JSON in v1 due to CICFlowMeter feature mismatch.)*
- **Alert Correlation & Risk Scoring:** Deduplicated incident grouping across `(src_ip, dest_ip, category, time_window)` (`sentinel/analytics/correlator.py`) and transparent weighted scoring $R = 0.35S + 0.30B + 0.25M + 0.10C$ with explicit missing-signal accounting (`sentinel/analytics/risk_scoring.py`).
- **In-Memory Management:** Bounded `deque` + `OrderedDict` + `dict` store with JSONL incident export/restore and reset (`sentinel/core/store.py`)—no traditional database required.
- **Backend & Dashboard:** FastAPI REST + WebSocket backend (`sentinel/api/main.py`) and five-section analyst Streamlit dashboard (`dashboard/app.py`).

---

## Directory Structure

```text
SENTINEL/
├── notebooks/
│   ├── SENTINEL_Master_Colab.ipynb  # Unified single-runtime Colab notebook (Phases 1-10)
│   ├── 01_environment_setup.ipynb
│   ├── 02_traffic_generation.ipynb
│   ├── 03_suricata_detection.ipynb
│   ├── 04_event_processing.ipynb
│   ├── 05_behavioral_detection.ipynb
│   ├── 06_ml_training.ipynb
│   ├── 07_risk_correlation.ipynb
│   └── 08_dashboard.ipynb
├── sentinel/
│   ├── core/          # config.py, schemas.py, store.py, pipeline.py
│   ├── ingestion/     # eve_parser.py
│   ├── detection/     # suricata_runner.py, behavioral.py
│   ├── analytics/     # ml_pipeline.py, correlator.py, risk_scoring.py
│   └── api/           # main.py, schemas.py
├── rules/
│   └── sentinel.rules
├── dashboard/
│   └── app.py
├── tests/
│   ├── verify_phase7.py
│   ├── verify_phase8_api.py
│   └── run_all_acceptance_tests.py
├── docs/
│   └── SENTINEL_ACADEMIC_REPORT.md
├── models/
├── sample_data/
├── reports/
└── requirements.txt
```

---

## Running in Google Colab

### Option A — Single Unified Notebook (Recommended)
Open [notebooks/SENTINEL_Master_Colab.ipynb](notebooks/SENTINEL_Master_Colab.ipynb) in Google Colab (`Runtime -> Change runtime type -> CPU`) and run **Cells 1–11** in order. It clones the repository, installs Suricata and dependencies, runs all detection/ML/correlation phases, executes the 12 acceptance tests, and launches the embedded FastAPI + Streamlit dashboard in one shared runtime.

### Option B — Modular Phase-by-Phase Notebooks (Execution Order)

1. Run `notebooks/01_environment_setup.ipynb` — installs Suricata + Python dependencies and sets up `/content/SENTINEL` and `/tmp/sentinel_runtime`.
2. Run `notebooks/02_traffic_generation.ipynb` — generates controlled synthetic Scapy PCAP scenarios.
3. Run `notebooks/03_suricata_detection.ipynb` — validates `rules/sentinel.rules` (`suricata -T`), runs Suricata (`-r`), and parses `eve.json`.
4. Run `notebooks/04_event_processing.ipynb` — validates EVE JSON normalization, malformed/missing/duplicate tests, and streaming throughput.
5. Run `notebooks/05_behavioral_detection.ipynb` — verifies port scan, connection burst, traffic anomaly, and auth-log brute-force detection.
6. Run `notebooks/06_ml_training.ipynb` — trains and evaluates Random Forest + Isolation Forest on CIC-IDS2017 CSVs (or synthetic CIC-schema smoke test) and exports `models/random_forest.joblib` + `reports/ml_evaluation.json`.
7. Run `notebooks/07_risk_correlation.ipynb` — tests incident correlation, duplicate suppression, and weighted risk scoring.
8. Run end-to-end verification tests in Colab:
   ```bash
   python tests/verify_phase7.py
   python tests/verify_phase8_api.py
   python tests/run_all_acceptance_tests.py
   ```
9. Run `notebooks/08_dashboard.ipynb` — launches FastAPI (`127.0.0.1:8000`) and Streamlit (`127.0.0.1:8501`) inside the Colab session.

---

## FastAPI Endpoints

- `GET /api/health`
- `GET /api/alerts` & `GET /api/alerts/{id}`
- `GET /api/incidents`, `GET /api/incidents/{id}`, & `PATCH /api/incidents/{id}`
- `GET /api/analytics/summary`, `GET /api/analytics/detections`, & `GET /api/analytics/ml`
- `GET /api/traffic/stats`
- `GET /api/pcaps` & `POST /api/process-pcap`
- `POST /api/reset`
- `WS /ws/alerts`

---

## Academic Documentation

See [docs/SENTINEL_ACADEMIC_REPORT.md](docs/SENTINEL_ACADEMIC_REPORT.md) for the complete academic write-up (Abstract, Problem Statement, Literature Review, Proposed Architecture, Methodology, Experimental Setup, Limitations, Future Scope, and References).
