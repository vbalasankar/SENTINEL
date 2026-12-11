"""Pydantic request and response schemas for the SENTINEL FastAPI backend (Phase 8)."""

from __future__ import annotations

from typing import Any, Dict, List, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field

from sentinel.core.schemas import Incident, StandardAlert


class HealthResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: Literal["ok"]
    version: str
    suricata_available: bool
    suricata_version: Optional[str] = None
    runtime_note: str
    events_in_memory: int
    alerts_in_memory: int
    incidents_in_memory: int


class AlertListResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    count: int
    alerts: List[StandardAlert]


class IncidentListResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    count: int
    incidents: List[Incident]


class IncidentUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: Optional[Literal["open", "investigating", "resolved", "false_positive"]] = None
    note: Optional[str] = Field(default=None, max_length=2000)


class SummaryResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    total_events_ingested: int
    events_in_memory: int
    total_flows_processed: int
    total_alerts: int
    total_incidents: int
    active_incidents: int
    high_risk_incidents: int
    memory_limits: Dict[str, int]
    last_run: Dict[str, Any]


class DetectionAnalyticsResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    alerts_by_method: Dict[str, int]
    alerts_by_severity: Dict[str, int]
    alerts_by_category: Dict[str, int]
    incidents_by_severity: Dict[str, int]
    incidents_by_status: Dict[str, int]
    incidents_by_category: Dict[str, int]


class IpTrafficEntry(BaseModel):
    model_config = ConfigDict(extra="forbid")

    ip: str
    events: int


class TrafficStatsResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    total_events_ingested: int
    total_flows_processed: int
    total_bytes_observed: int
    event_type_distribution: Dict[str, int]
    protocol_distribution: Dict[str, int]
    top_source_ips: List[IpTrafficEntry]
    top_destination_ips: List[IpTrafficEntry]


class ProcessPcapResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    source: str
    events_added: int
    alerts_generated: int
    alerts_added: int
    incidents_active: int
    malformed_lines: int
    duplicates_skipped: int
    processing_seconds: float
    evaluated_methods: List[str]
    new_alerts: List[StandardAlert]
    incidents: List[Incident]


class ResetResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: Literal["reset"]
    message: str


class PcapListResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    pcaps: List[str]
