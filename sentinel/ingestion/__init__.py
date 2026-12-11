"""EVE JSON parsing and event normalization modules (Phase 3)."""

from sentinel.ingestion.eve_parser import (
    EveProcessor,
    ProcessingStats,
    normalized_event_to_alert,
    normalize_timestamp,
    validate_ip,
    validate_port,
)

__all__ = [
    "EveProcessor",
    "ProcessingStats",
    "normalized_event_to_alert",
    "normalize_timestamp",
    "validate_ip",
    "validate_port",
]
