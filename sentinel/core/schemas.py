"""Standardized Pydantic schemas for SENTINEL events, alerts, and incidents."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Dict, List, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field


class NormalizedEvent(BaseModel):
    """Common normalized event schema produced from Suricata EVE JSON records."""

    model_config = ConfigDict(extra="forbid")

    event_id: str = Field(..., description="Deterministic SHA-256 fingerprint for deduplication.")
    timestamp: datetime = Field(..., description="Normalized UTC timestamp.")
    timestamp_epoch: float = Field(..., description="UTC Unix epoch timestamp in seconds.")
    event_type: str = Field(..., description="Normalized EVE event type (alert, flow, dns, http, tls, stats, etc.).")

    src_ip: Optional[str] = Field(default=None, description="Validated source IPv4/IPv6 address.")
    src_port: Optional[int] = Field(default=None, ge=0, le=65535, description="Validated source port.")
    dest_ip: Optional[str] = Field(default=None, description="Validated destination IPv4/IPv6 address.")
    dest_port: Optional[int] = Field(default=None, ge=0, le=65535, description="Validated destination port.")
    proto: str = Field(default="UNKNOWN", description="Normalized uppercase transport/network protocol.")
    app_proto: Optional[str] = Field(default=None, description="Detected application protocol if present.")
    flow_id: Optional[int] = Field(default=None, description="Suricata flow identifier if present.")

    # Alert-specific promoted attributes (None for non-alert events)
    signature: Optional[str] = Field(default=None)
    signature_id: Optional[int] = Field(default=None)
    category: Optional[str] = Field(default=None)
    severity: Optional[int] = Field(default=None)

    # Event-type-specific normalized metadata and preserved original record
    details: Dict[str, Any] = Field(default_factory=dict)
    raw_evidence: Dict[str, Any] = Field(default_factory=dict)
    warnings: List[str] = Field(default_factory=list)


class StandardAlert(BaseModel):
    """Standardized alert schema emitted by signature, behavioral, and ML detectors."""

    model_config = ConfigDict(extra="forbid")

    alert_id: str
    timestamp: datetime
    timestamp_epoch: float
    src_ip: Optional[str] = None
    src_port: Optional[int] = None
    dest_ip: Optional[str] = None
    dest_port: Optional[int] = None
    proto: str = "UNKNOWN"
    detection_method: Literal["signature", "behavioral", "ml"]
    category: str
    signature: str
    signature_id: Optional[int] = None
    severity: Literal["low", "medium", "high", "critical"]
    raw_severity_score: float = Field(..., ge=0.0, le=100.0)
    confidence: float = Field(..., ge=0.0, le=1.0)
    description: str
    evidence: Dict[str, Any] = Field(default_factory=dict)
    related_event_ids: List[str] = Field(default_factory=list)


class AuthEvent(BaseModel):
    """Normalized authentication log record used for brute-force detection."""

    model_config = ConfigDict(extra="forbid")

    event_id: str
    timestamp: datetime
    timestamp_epoch: float
    src_ip: Optional[str] = None
    dest_ip: Optional[str] = None
    dest_port: Optional[int] = Field(default=None, ge=0, le=65535)
    username: Optional[str] = None
    service: str = "ssh"
    status: Literal["failed", "accepted", "unknown"]
    raw_line: str = ""


class RiskBreakdown(BaseModel):
    """Transparent breakdown of the weighted risk score R = 0.35S + 0.30B + 0.25M + 0.10C."""

    model_config = ConfigDict(extra="forbid")

    signature_score: Optional[float] = Field(default=None, ge=0.0, le=100.0)
    behavioral_score: Optional[float] = Field(default=None, ge=0.0, le=100.0)
    ml_score: Optional[float] = Field(default=None, ge=0.0, le=100.0)
    context_score: Optional[float] = Field(default=None, ge=0.0, le=100.0)

    evaluated_signals: List[str] = Field(default_factory=list)
    missing_signals: List[str] = Field(default_factory=list)
    signal_coverage: float = Field(..., ge=0.0, le=1.0)
    applied_weights: Dict[str, float] = Field(default_factory=dict)
    context_factors: List[str] = Field(default_factory=list)

    unadjusted_weighted_score: float = Field(..., ge=0.0, le=100.0)
    final_risk_score: float = Field(..., ge=0.0, le=100.0)
    severity: Literal["low", "medium", "high", "critical"]


class Incident(BaseModel):
    """Correlated security incident grouping related alerts within a time window."""

    model_config = ConfigDict(extra="forbid")

    incident_id: str
    src_ip: Optional[str] = None
    dest_ip: Optional[str] = None
    detection_category: str
    related_alert_ids: List[str] = Field(default_factory=list)
    detection_methods: List[str] = Field(default_factory=list)
    evidence: Dict[str, Any] = Field(default_factory=dict)
    first_observed: datetime
    first_observed_epoch: float
    last_observed: datetime
    last_observed_epoch: float
    risk_score: float = Field(..., ge=0.0, le=100.0)
    risk_breakdown: RiskBreakdown
    severity: Literal["low", "medium", "high", "critical"]
    status: Literal["open", "investigating", "resolved", "false_positive"] = "open"
    notes: List[str] = Field(default_factory=list)
