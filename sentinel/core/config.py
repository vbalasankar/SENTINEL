"""Centralized configuration and configurable thresholds for SENTINEL.

All paths, detection windows, and scoring weights are defined here rather than
hardcoded across modules.
"""

from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict
import os


def resolve_project_root() -> Path:
    """Resolve the SENTINEL project root directory.

    Priority:
    1. SENTINEL_ROOT environment variable (if set).
    2. Current working directory if it contains 'sentinel/'.
    3. Default Colab directory '/content/SENTINEL' if it exists.
    4. Parent of this package directory.
    """
    env_root = os.environ.get("SENTINEL_ROOT")
    if env_root:
        return Path(env_root).resolve()

    cwd = Path.cwd()
    if (cwd / "sentinel").is_dir():
        return cwd.resolve()

    colab_default = Path("/content/SENTINEL")
    if colab_default.is_dir():
        return colab_default.resolve()

    return Path(__file__).resolve().parents[2]


@dataclass
class SentinelConfig:
    """Master configuration object for SENTINEL."""

    project_root: Path = field(default_factory=resolve_project_root)
    runtime_dir: Path = field(default_factory=lambda: Path("/tmp/sentinel_runtime"))

    # Suricata paths
    suricata_config_path: Path = Path("/etc/suricata/suricata.yaml")

    # Behavioral detection defaults (used in Phase 4)
    port_scan_unique_ports_threshold: int = 10
    port_scan_window_seconds: int = 10
    connection_burst_count_threshold: int = 20
    connection_burst_window_seconds: int = 5
    connection_burst_baseline_multiplier: float = 3.0
    brute_force_failed_attempts_threshold: int = 5
    brute_force_window_seconds: int = 60
    anomaly_window_seconds: int = 10
    anomaly_zscore_threshold: float = 3.0
    anomaly_min_flows_threshold: int = 10
    anomaly_one_way_ratio_threshold: float = 0.85

    # Alert correlation defaults (used in Phase 6)
    correlation_window_seconds: int = 300

    # Risk scoring weights: R = 0.35*S + 0.30*B + 0.25*M + 0.10*C (Phase 6)
    risk_weights: Dict[str, float] = field(
        default_factory=lambda: {
            "signature": 0.35,
            "behavioral": 0.30,
            "ml": 0.25,
            "context": 0.10,
        }
    )
    # Configurable initial severity bands (0-29 low, 30-59 medium, 60-79 high, 80-100 critical)
    risk_severity_bands: Dict[str, int] = field(
        default_factory=lambda: {
            "critical_min": 80,
            "high_min": 60,
            "medium_min": 30,
        }
    )

    # Bounded in-memory capacities (used in Phase 7)
    max_events_in_memory: int = 10000
    max_alerts_in_memory: int = 2000
    max_incidents_in_memory: int = 1000

    @property
    def rules_dir(self) -> Path:
        return self.project_root / "rules"

    @property
    def rules_file(self) -> Path:
        return self.rules_dir / "sentinel.rules"

    @property
    def sample_data_dir(self) -> Path:
        return self.project_root / "sample_data"

    @property
    def models_dir(self) -> Path:
        return self.project_root / "models"

    @property
    def reports_dir(self) -> Path:
        return self.project_root / "reports"

    @property
    def pcaps_dir(self) -> Path:
        return self.runtime_dir / "pcaps"

    @property
    def suricata_logs_dir(self) -> Path:
        return self.runtime_dir / "suricata_logs"

    def ensure_directories(self) -> None:
        """Create required project and temporary runtime directories."""
        for directory in [
            self.rules_dir,
            self.sample_data_dir,
            self.models_dir,
            self.reports_dir,
            self.pcaps_dir,
            self.suricata_logs_dir,
        ]:
            directory.mkdir(parents=True, exist_ok=True)
