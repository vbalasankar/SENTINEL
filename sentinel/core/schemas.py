from __future__ import annotations

from datetime import datetime
from typing import Any, Dict, List, Literal, Optional
from pydantic import BaseModel, ConfigDict, Field


class NormalizedEvent(BaseModel):
    model_config = ConfigDict(extra="forbid")

    event_id: str
    timestamp: datetime
    timestamp_epoch: float
    event_type: str

    src_ip: Optional[str] = None
    src_port: Optional[int] = Field(default=None, ge=0, le=65535)
    dest_ip: Optional[str] = None
    dest_port: Optional[int] = Field(default=None, ge=0, le=65535)
    proto: str = "UNKNOWN"
    app_proto: Optional[str] = None
    flow_id: Optional[int] = None

    signature: Optional[str] = None
    signature_id: Optional[int] = None
    category: Optional[str] = None
    severity: Optional[int] = None

    details: Dict[str, Any] = Field(default_factory=dict)
    raw_evidence: Dict[str, Any] = Field(default_factory=dict)
    warnings: List[str] = Field(default_factory=list)


class StandardAlert(BaseModel):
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
