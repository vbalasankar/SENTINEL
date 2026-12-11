from __future__ import annotations

import ipaddress
from typing import Dict, Iterable, List, Literal, Optional, Set, Tuple

from sentinel.core.config import SentinelConfig
from sentinel.core.schemas import RiskBreakdown, StandardAlert

_SENS_PORTS: Set[int] = {
    21, 22, 23, 25, 53, 135, 139, 445, 1433, 1521, 3306, 3389, 5432, 5900, 6379, 8080, 9200
}


def map_score_to_severity(
    score: float,
    config: Optional[SentinelConfig] = None,
) -> Literal["low", "medium", "high", "critical"]:
    cfg = config or SentinelConfig()
    b = cfg.risk_severity_bands
    if score >= b["critical_min"]:
        return "critical"
    if score >= b["high_min"]:
        return "high"
    if score >= b["medium_min"]:
        return "medium"
    return "low"


def _is_ext(ip: Optional[str]) -> bool:
    if not ip:
        return False
    try:
        o = ipaddress.ip_address(ip)
        return not (o.is_private or o.is_loopback or o.is_link_local)
    except ValueError:
        return False


def _is_int(ip: Optional[str]) -> bool:
    if not ip:
        return False
    try:
        return ipaddress.ip_address(ip).is_private
    except ValueError:
        return False


def compute_contextual_score(alerts: Iterable[StandardAlert]) -> Tuple[float, List[str]]:
    als = list(alerts)
    if not als:
        return 0.0, []

    sc = 0.0
    fac: List[str] = []
    pts: Set[int] = set()
    ext_in = False
    mths: Set[str] = set()

    for al in als:
        mths.add(al.detection_method)
        if al.dest_port is not None:
            pts.add(int(al.dest_port))
        for k in ("sample_dest_ports", "target_ports"):
            rp = al.evidence.get(k)
            if isinstance(rp, list):
                for p in rp:
                    if isinstance(p, int):
                        pts.add(p)

        if _is_ext(al.src_ip) and (
            _is_int(al.dest_ip)
            or any(_is_int(t) for t in al.evidence.get("target_ips", []) if isinstance(t, str))
        ):
            ext_in = True

    hit = sorted(pts & _SENS_PORTS)
    if hit:
        sc += 35.0
        fac.append(f"sensitive_ports_targeted:{hit[:8]}")
    if ext_in:
        sc += 25.0
        fac.append("external_source_to_internal_target")
    if len(mths) >= 2:
        sc += 25.0
        fac.append(f"multi_engine_corroboration:{sorted(mths)}")
    if len(als) >= 3:
        sc += 15.0
        fac.append(f"persistent_alert_volume:{len(als)}")

    return min(100.0, round(sc, 2)), fac


def calculate_risk_score(
    alerts: Iterable[StandardAlert],
    evaluated_methods: Optional[Set[str]] = None,
    ml_evidence_score: Optional[float] = None,
    config: Optional[SentinelConfig] = None,
) -> RiskBreakdown:
    cfg = config or SentinelConfig()
    als = list(alerts)
    wts = dict(cfg.risk_weights)

    inf_m = {a.detection_method for a in als}
    if ml_evidence_score is not None:
        inf_m.add("ml")
    act = set(evaluated_methods) if evaluated_methods is not None else inf_m

    s_vals = [a.raw_severity_score for a in als if a.detection_method == "signature"]
    b_als = [a for a in als if a.detection_method == "behavioral"]
    m_vals = [a.raw_severity_score for a in als if a.detection_method == "ml"]

    if s_vals:
        s_sc: Optional[float] = round(min(100.0, max(s_vals)), 2)
    elif "signature" in act:
        s_sc = 0.0
    else:
        s_sc = None

    if b_als:
        bcats = {a.category for a in b_als}
        b_sc: Optional[float] = round(min(100.0, max(a.raw_severity_score for a in b_als) + 5.0 * max(0, len(bcats) - 1)), 2)
    elif "behavioral" in act:
        b_sc = 0.0
    else:
        b_sc = None

    if ml_evidence_score is not None:
        m_sc: Optional[float] = round(max(0.0, min(100.0, float(ml_evidence_score))), 2)
    elif m_vals:
        m_sc = round(min(100.0, max(m_vals)), 2)
    elif "ml" in act:
        m_sc = 0.0
    else:
        m_sc = None

    c_sc, fac = compute_contextual_score(als) if als else (0.0, [])

    comp: Dict[str, Optional[float]] = {
        "signature": s_sc,
        "behavioral": b_sc,
        "ml": m_sc,
        "context": c_sc,
    }
    ev_sig = [k for k, v in comp.items() if v is not None]
    ms_sig = [k for k, v in comp.items() if v is None]

    raw_r = sum(wts.get(k, 0.0) * float(v) for k, v in comp.items() if v is not None)
    w_sum = sum(wts.get(k, 0.0) for k in ev_sig)

    if w_sum > 0:
        app_w = {k: round(wts.get(k, 0.0) / w_sum, 4) for k in ev_sig}
        fin = raw_r / w_sum
    else:
        app_w = {}
        fin = 0.0

    fin_c = round(max(0.0, min(100.0, fin)), 2)
    raw_c = round(max(0.0, min(100.0, raw_r)), 2)
    cov = round(max(0.0, min(1.0, w_sum)), 4)

    return RiskBreakdown(
        signature_score=s_sc,
        behavioral_score=b_sc,
        ml_score=m_sc,
        context_score=c_sc,
        evaluated_signals=ev_sig,
        missing_signals=ms_sig,
        signal_coverage=cov,
        applied_weights=app_w,
        context_factors=fac,
        unadjusted_weighted_score=raw_c,
        final_risk_score=fin_c,
        severity=map_score_to_severity(fin_c, cfg),
    )


def explain_scoring_concepts() -> Dict[str, str]:
    return {
        "risk_score": "Composite 0-100 prioritization score combining signature (S), behavioral (B), ML (M), and context (C).",
        "model_probability": "Classifier likelihood P(attack | x) in [0, 1] from one ML model; does not include asset context.",
        "detection_confidence": "Certainty in [0, 1] that observed events match a rule or behavioral threshold.",
    }
