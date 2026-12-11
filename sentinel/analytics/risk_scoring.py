"""Transparent weighted risk scoring for SENTINEL (Phase 6).

Implements:
    R = 0.35*S + 0.30*B + 0.25*M + 0.10*C

All component inputs (S, B, M, C) are normalized to [0, 100].
Missing signals (detectors that were not run) are tracked explicitly as None
rather than silently fabricated, and weights are renormalized over evaluated
signals while recording both unadjusted and normalized scores plus signal coverage.
"""

from __future__ import annotations

import ipaddress
from typing import Any, Dict, Iterable, List, Literal, Optional, Set, Tuple

from sentinel.core.config import SentinelConfig
from sentinel.core.schemas import RiskBreakdown, StandardAlert

_SENSITIVE_PORTS: Set[int] = {
    21, 22, 23, 25, 53, 135, 139, 445, 1433, 1521, 3306, 3389, 5432, 5900, 6379, 8080, 9200
}


def map_score_to_severity(
    score: float,
    config: Optional[SentinelConfig] = None,
) -> Literal["low", "medium", "high", "critical"]:
    """Map a 0-100 risk score to configurable severity bands."""
    cfg = config or SentinelConfig()
    bands = cfg.risk_severity_bands
    if score >= bands["critical_min"]:
        return "critical"
    if score >= bands["high_min"]:
        return "high"
    if score >= bands["medium_min"]:
        return "medium"
    return "low"


def _is_external_ip(ip_str: Optional[str]) -> bool:
    if not ip_str:
        return False
    try:
        ip_obj = ipaddress.ip_address(ip_str)
        return not (ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local)
    except ValueError:
        return False


def _is_internal_ip(ip_str: Optional[str]) -> bool:
    if not ip_str:
        return False
    try:
        return ipaddress.ip_address(ip_str).is_private
    except ValueError:
        return False


def compute_contextual_score(alerts: Iterable[StandardAlert]) -> Tuple[float, List[str]]:
    """Compute transparent 0-100 contextual risk score C and human-readable reasons."""
    alert_list = list(alerts)
    if not alert_list:
        return 0.0, []

    score = 0.0
    factors: List[str] = []

    observed_ports: Set[int] = set()
    has_external_to_internal = False
    methods: Set[str] = set()

    for alert in alert_list:
        methods.add(alert.detection_method)
        if alert.dest_port is not None:
            observed_ports.add(int(alert.dest_port))
        for key in ("sample_dest_ports", "target_ports"):
            raw_ports = alert.evidence.get(key)
            if isinstance(raw_ports, list):
                for p in raw_ports:
                    if isinstance(p, int):
                        observed_ports.add(p)

        if _is_external_ip(alert.src_ip) and (
            _is_internal_ip(alert.dest_ip)
            or any(_is_internal_ip(t) for t in alert.evidence.get("target_ips", []) if isinstance(t, str))
        ):
            has_external_to_internal = True

    sensitive_hit = sorted(observed_ports & _SENSITIVE_PORTS)
    if sensitive_hit:
        score += 35.0
        factors.append(f"sensitive_ports_targeted:{sensitive_hit[:8]}")

    if has_external_to_internal:
        score += 25.0
        factors.append("external_source_to_internal_target")

    if len(methods) >= 2:
        score += 25.0
        factors.append(f"multi_engine_corroboration:{sorted(methods)}")

    if len(alert_list) >= 3:
        score += 15.0
        factors.append(f"persistent_alert_volume:{len(alert_list)}")

    return min(100.0, round(score, 2)), factors


def calculate_risk_score(
    alerts: Iterable[StandardAlert],
    evaluated_methods: Optional[Set[str]] = None,
    ml_evidence_score: Optional[float] = None,
    config: Optional[SentinelConfig] = None,
) -> RiskBreakdown:
    """Calculate R = 0.35*S + 0.30*B + 0.25*M + 0.10*C with explicit missing-signal handling.

    Args:
        alerts: Correlated alerts belonging to one incident.
        evaluated_methods: Explicit set of detection engines that actually executed
            (subset of {"signature", "behavioral", "ml"}). When None, inferred strictly
            from observed alert detection_methods (plus "ml" if ml_evidence_score is passed).
        ml_evidence_score: Optional 0-100 ML evidence score when CICFlowMeter features were scored.
        config: Optional SentinelConfig overriding weights and severity bands.
    """
    cfg = config or SentinelConfig()
    alert_list = list(alerts)
    weights = dict(cfg.risk_weights)

    inferred_methods = {a.detection_method for a in alert_list}
    if ml_evidence_score is not None:
        inferred_methods.add("ml")

    active_methods = set(evaluated_methods) if evaluated_methods is not None else inferred_methods

    sig_scores = [a.raw_severity_score for a in alert_list if a.detection_method == "signature"]
    beh_alerts = [a for a in alert_list if a.detection_method == "behavioral"]
    ml_scores = [a.raw_severity_score for a in alert_list if a.detection_method == "ml"]

    s_score: Optional[float]
    if sig_scores:
        s_score = round(min(100.0, max(sig_scores)), 2)
    elif "signature" in active_methods:
        s_score = 0.0
    else:
        s_score = None

    b_score: Optional[float]
    if beh_alerts:
        distinct_beh_cats = {a.category for a in beh_alerts}
        multi_cat_bonus = 5.0 * max(0, len(distinct_beh_cats) - 1)
        b_score = round(min(100.0, max(a.raw_severity_score for a in beh_alerts) + multi_cat_bonus), 2)
    elif "behavioral" in active_methods:
        b_score = 0.0
    else:
        b_score = None

    m_score: Optional[float]
    if ml_evidence_score is not None:
        m_score = round(max(0.0, min(100.0, float(ml_evidence_score))), 2)
    elif ml_scores:
        m_score = round(min(100.0, max(ml_scores)), 2)
    elif "ml" in active_methods:
        m_score = 0.0
    else:
        m_score = None

    c_score: Optional[float]
    context_factors: List[str]
    if alert_list:
        c_score, context_factors = compute_contextual_score(alert_list)
    else:
        c_score, context_factors = 0.0, []

    component_scores: Dict[str, Optional[float]] = {
        "signature": s_score,
        "behavioral": b_score,
        "ml": m_score,
        "context": c_score,
    }

    evaluated_signals = [k for k, val in component_scores.items() if val is not None]
    missing_signals = [k for k, val in component_scores.items() if val is None]

    unadjusted = sum(
        weights.get(k, 0.0) * float(val)
        for k, val in component_scores.items()
        if val is not None
    )
    available_weight_sum = sum(weights.get(k, 0.0) for k in evaluated_signals)

    if available_weight_sum > 0:
        applied_weights = {
            k: round(weights.get(k, 0.0) / available_weight_sum, 4)
            for k in evaluated_signals
        }
        final_score = unadjusted / available_weight_sum
    else:
        applied_weights = {}
        final_score = 0.0

    final_clamped = round(max(0.0, min(100.0, final_score)), 2)
    unadjusted_clamped = round(max(0.0, min(100.0, unadjusted)), 2)
    coverage = round(max(0.0, min(1.0, available_weight_sum)), 4)

    return RiskBreakdown(
        signature_score=s_score,
        behavioral_score=b_score,
        ml_score=m_score,
        context_score=c_score,
        evaluated_signals=evaluated_signals,
        missing_signals=missing_signals,
        signal_coverage=coverage,
        applied_weights=applied_weights,
        context_factors=context_factors,
        unadjusted_weighted_score=unadjusted_clamped,
        final_risk_score=final_clamped,
        severity=map_score_to_severity(final_clamped, cfg),
    )


def explain_scoring_concepts() -> Dict[str, str]:
    """Document the distinction between risk score, model probability, and detection confidence."""
    return {
        "risk_score": (
            "Composite prioritization score (0-100) combining multi-engine threat evidence "
            "(signature S, behavioral B, ML M) and operational context C to rank analyst response."
        ),
        "model_probability": (
            "Statistical class likelihood P(attack | features) in [0, 1] estimated by a trained "
            "classifier on its feature distribution; it does not encode asset value or corroboration."
        ),
        "detection_confidence": (
            "Detector certainty in [0, 1] that observed telemetry matches a rule or behavioral "
            "pattern (e.g., 15 scanned ports vs a threshold of 10), independent of potential impact."
        ),
    }
