"""SENTINEL Analyst Dashboard (Phase 9).

Strictly decoupled from detection internals: communicates exclusively with the
FastAPI backend over HTTP. Clearly distinguishes demonstration preview data from
actual backend PCAP/EVE analysis results.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import requests
import streamlit as st

st.set_page_config(
    page_title="SENTINEL NIDS Dashboard",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

DEFAULT_API_URL = "http://127.0.0.1:8000"


def api_request(
    method: str,
    base_url: str,
    path: str,
    timeout: int = 30,
    **kwargs: Any,
) -> Tuple[Optional[Any], Optional[str]]:
    """Execute an HTTP request against FastAPI and return (json_data, error_message)."""
    url = f"{base_url.rstrip('/')}{path}"
    try:
        resp = requests.request(method=method, url=url, timeout=timeout, **kwargs)
        if resp.status_code >= 400:
            try:
                detail = resp.json().get("detail", resp.text)
            except Exception:
                detail = resp.text
            return None, f"HTTP {resp.status_code}: {detail}"
        return resp.json(), None
    except requests.RequestException as exc:
        return None, f"Connection error ({url}): {exc}"


def build_demo_bundle() -> Dict[str, Any]:
    """Return clearly labeled synthetic demonstration fixtures for UI preview only."""
    return {
        "summary": {
            "total_events_ingested": 24,
            "events_in_memory": 24,
            "total_flows_processed": 20,
            "total_alerts": 3,
            "total_incidents": 2,
            "active_incidents": 2,
            "high_risk_incidents": 1,
            "last_run": {
                "source": "DEMO_FIXTURE_ONLY",
                "events_added": 24,
                "alerts_generated": 3,
                "processing_seconds": 0.12,
                "evaluated_methods": ["signature", "behavioral"],
            },
        },
        "detections": {
            "alerts_by_method": {"signature": 2, "behavioral": 1},
            "alerts_by_severity": {"high": 1, "medium": 1, "low": 1},
            "alerts_by_category": {"Attempted Information Leak": 1, "port_scan": 1, "policy-violation": 1},
        },
        "traffic": {
            "total_events_ingested": 24,
            "total_flows_processed": 20,
            "total_bytes_observed": 2450,
            "protocol_distribution": {"TCP": 22, "UDP": 2},
            "top_source_ips": [
                {"ip": "203.0.113.50", "events": 17},
                {"ip": "192.168.1.20", "events": 7},
            ],
            "top_destination_ips": [
                {"ip": "192.168.1.10", "events": 17},
                {"ip": "198.51.100.10", "events": 5},
                {"ip": "192.0.2.53", "events": 2},
            ],
        },
        "alerts": [
            {
                "alert_id": "demo_sig_9000001",
                "timestamp": "2023-11-14T22:13:34+00:00",
                "src_ip": "203.0.113.50",
                "dest_ip": "192.168.1.10",
                "dest_port": 445,
                "proto": "TCP",
                "detection_method": "signature",
                "category": "Attempted Information Leak",
                "signature": "SENTINEL Possible TCP SYN Port Scan",
                "severity": "medium",
                "raw_severity_score": 55.0,
                "confidence": 0.85,
                "description": "Demo signature alert",
                "evidence": {"signature_id": 9000001},
            },
            {
                "alert_id": "demo_beh_pscan",
                "timestamp": "2023-11-14T22:13:37+00:00",
                "src_ip": "203.0.113.50",
                "dest_ip": "192.168.1.10",
                "dest_port": None,
                "proto": "TCP",
                "detection_method": "behavioral",
                "category": "port_scan",
                "signature": "SENTINEL Behavioral Port Scan Detected",
                "severity": "high",
                "raw_severity_score": 67.5,
                "confidence": 0.80,
                "description": "Demo 15 unique ports probed in 10s",
                "evidence": {"unique_dest_ports_count": 15, "sample_dest_ports": [21, 22, 23, 80, 443, 445]},
            },
        ],
        "incidents": [
            {
                "incident_id": "INC-DEMO00000001",
                "src_ip": "203.0.113.50",
                "dest_ip": "192.168.1.10",
                "detection_category": "reconnaissance",
                "related_alert_ids": ["demo_sig_9000001", "demo_beh_pscan"],
                "detection_methods": ["behavioral", "signature"],
                "first_observed": "2023-11-14T22:13:34+00:00",
                "last_observed": "2023-11-14T22:13:37+00:00",
                "risk_score": 64.0,
                "severity": "high",
                "status": "open",
                "notes": ["Demonstration incident preview — not from live traffic."],
                "risk_breakdown": {
                    "signature_score": 55.0,
                    "behavioral_score": 67.5,
                    "ml_score": None,
                    "context_score": 85.0,
                    "missing_signals": ["ml"],
                    "signal_coverage": 0.75,
                    "final_risk_score": 64.0,
                    "context_factors": ["sensitive_ports_targeted", "external_source_to_internal_target"],
                },
                "evidence": {"alert_count": 2, "signatures": ["SENTINEL Possible TCP SYN Port Scan", "SENTINEL Behavioral Port Scan Detected"]},
            }
        ],
    }


def build_markdown_report(summary: Dict[str, Any], incidents: List[Dict[str, Any]], is_demo: bool) -> str:
    """Generate a downloadable Markdown incident report."""
    lines = [
        "# SENTINEL Incident Analysis Report",
        f"- **Generated (UTC):** {datetime.now(timezone.utc).isoformat()}",
        f"- **Data Origin:** {'DEMONSTRATION FIXTURE (NOT REAL CAPTURE)' if is_demo else 'Actual Backend Analysis'}",
        f"- **Processed Flows:** {summary.get('total_flows_processed', 0)}",
        f"- **Total Alerts:** {summary.get('total_alerts', 0)}",
        f"- **Total Incidents:** {summary.get('total_incidents', 0)}",
        "",
        "## Correlated Incidents",
    ]
    if not incidents:
        lines.append("_No incidents recorded._")
    for inc in incidents:
        lines.extend([
            f"### {inc.get('incident_id')} — {inc.get('detection_category')} ({str(inc.get('severity')).upper()})",
            f"- **Source IP:** `{inc.get('src_ip')}` -> **Destination IP:** `{inc.get('dest_ip')}`",
            f"- **Risk Score:** {inc.get('risk_score')} / 100 | **Status:** {inc.get('status')}",
            f"- **Detection Methods:** {', '.join(inc.get('detection_methods', []))}",
            f"- **Window:** {inc.get('first_observed')} to {inc.get('last_observed')}",
            f"- **Notes:** {inc.get('notes', [])}",
            "",
        ])
    return "\n".join(lines)


def main() -> None:
    if "demo_mode" not in st.session_state:
        st.session_state["demo_mode"] = False
    if "last_process_status" not in st.session_state:
        st.session_state["last_process_status"] = None

    st.title("🛡️ SENTINEL — Network Intrusion & Threat Analysis Dashboard")
    st.caption("Hybrid Signature-Based, Behavioral, and ML-Assisted Network Threat Prioritization")

    # ------------------------------------------------------------------
    # Sidebar: Backend Connection, PCAP Selection/Upload, Mode & Reports
    # ------------------------------------------------------------------
    with st.sidebar:
        st.header("Control Panel")
        api_url = st.text_input("FastAPI Backend URL", value=DEFAULT_API_URL)
        health_data, health_err = api_request("GET", api_url, "/api/health", timeout=5)

        if health_data:
            st.success(f"Backend Connected (v{health_data.get('version')})")
            st.caption(
                f"Suricata: {'Ready' if health_data.get('suricata_available') else 'Unavailable'} | "
                f"Ephemeral session memory"
            )
        else:
            st.error("Backend Unreachable")
            st.caption(health_err or "Start FastAPI with uvicorn sentinel.api.main:app")

        st.divider()
        st.subheader("PCAP Analysis")
        include_behavioral = st.checkbox("Enable Behavioral Detection", value=True)

        pcaps_resp, _ = api_request("GET", api_url, "/api/pcaps", timeout=5) if health_data else (None, None)
        available_pcaps = (pcaps_resp or {}).get("pcaps", [])

        selected_pcap = st.selectbox(
            "Select existing PCAP",
            options=["-- Select PCAP --"] + available_pcaps,
        )
        if st.button("Analyze Selected PCAP", disabled=(selected_pcap == "-- Select PCAP --" or not health_data)):
            with st.spinner(f"Running Suricata + Behavioral pipeline on {selected_pcap}..."):
                res, err = api_request(
                    "POST",
                    api_url,
                    "/api/process-pcap",
                    timeout=90,
                    data={"pcap_name": selected_pcap, "include_behavioral": str(include_behavioral).lower()},
                )
            if err:
                st.session_state["last_process_status"] = ("error", err)
            else:
                st.session_state["demo_mode"] = False
                st.session_state["last_process_status"] = (
                    "success",
                    f"Processed {res['source']}: +{res['events_added']} events, "
                    f"{res['alerts_generated']} alerts in {res['processing_seconds']}s.",
                )
                st.rerun()

        uploaded_file = st.file_uploader("Or upload a PCAP (.pcap / .pcapng)", type=["pcap", "pcapng"])
        if st.button("Upload & Analyze PCAP", disabled=(uploaded_file is None or not health_data)):
            with st.spinner(f"Uploading and analyzing {uploaded_file.name}..."):
                res, err = api_request(
                    "POST",
                    api_url,
                    "/api/process-pcap",
                    timeout=90,
                    files={"file": (uploaded_file.name, uploaded_file.getvalue(), "application/vnd.tcpdump.pcap")},
                    data={"include_behavioral": str(include_behavioral).lower()},
                )
            if err:
                st.session_state["last_process_status"] = ("error", err)
            else:
                st.session_state["demo_mode"] = False
                st.session_state["last_process_status"] = (
                    "success",
                    f"Processed {res['source']}: +{res['events_added']} events, "
                    f"{res['alerts_generated']} alerts in {res['processing_seconds']}s.",
                )
                st.rerun()

        if st.session_state["last_process_status"]:
            kind, msg = st.session_state["last_process_status"]
            if kind == "success":
                st.success(msg)
            else:
                st.error(msg)

        st.divider()
        st.subheader("Data Mode & State")
        col_d1, col_d2 = st.columns(2)
        with col_d1:
            if st.button("Demo Preview"):
                st.session_state["demo_mode"] = True
                st.rerun()
        with col_d2:
            if st.button("Live Backend"):
                st.session_state["demo_mode"] = False
                st.rerun()

        if st.button("Reset In-Memory State", disabled=not health_data):
            _, err = api_request("POST", api_url, "/api/reset", timeout=10)
            if err:
                st.error(err)
            else:
                st.session_state["demo_mode"] = False
                st.session_state["last_process_status"] = ("success", "In-memory store cleared.")
                st.rerun()

    # ------------------------------------------------------------------
    # Fetch Active Data (Demonstration Fixture vs Live Backend)
    # ------------------------------------------------------------------
    is_demo = bool(st.session_state["demo_mode"])

    if is_demo:
        st.warning(
            "**DEMONSTRATION MODE ACTIVE:** Displaying static synthetic preview data for UI inspection. "
            "Switch to **Live Backend** and process a PCAP to view actual analysis results."
        )
        demo = build_demo_bundle()
        summary = demo["summary"]
        detections = demo["detections"]
        traffic = demo["traffic"]
        alerts = demo["alerts"]
        incidents = demo["incidents"]
        ml_data, _ = api_request("GET", api_url, "/api/analytics/ml", timeout=5) if health_data else (None, None)
    else:
        if not health_data:
            st.error("FastAPI backend is not reachable. Start the backend or click **Demo Preview** in the sidebar.")
            return
        summary, _ = api_request("GET", api_url, "/api/analytics/summary", timeout=10)
        detections, _ = api_request("GET", api_url, "/api/analytics/detections", timeout=10)
        traffic, _ = api_request("GET", api_url, "/api/traffic/stats", timeout=10)
        alerts_resp, _ = api_request("GET", api_url, "/api/alerts?limit=500", timeout=10)
        inc_resp, _ = api_request("GET", api_url, "/api/incidents?limit=200", timeout=10)
        ml_data, _ = api_request("GET", api_url, "/api/analytics/ml", timeout=10)

        summary = summary or {}
        detections = detections or {}
        traffic = traffic or {}
        alerts = (alerts_resp or {}).get("alerts", [])
        incidents = (inc_resp or {}).get("incidents", [])

        last_src = summary.get("last_run", {}).get("source")
        if last_src:
            st.info(f"**ACTUAL ANALYSIS RESULTS** — Latest processed source: `{last_src}`")
        else:
            st.info("**ACTUAL ANALYSIS MODE** — Store is currently empty. Select or upload a PCAP in the sidebar.")

    # Downloadable Incident Reports in Sidebar
    with st.sidebar:
        st.divider()
        st.subheader("Downloadable Reports")
        md_report = build_markdown_report(summary, incidents, is_demo=is_demo)
        st.download_button(
            "Download Incident Report (.md)",
            data=md_report,
            file_name="sentinel_incident_report.md",
            mime="text/markdown",
        )
        st.download_button(
            "Download Incidents (.json)",
            data=json.dumps({"is_demo": is_demo, "summary": summary, "incidents": incidents}, indent=2),
            file_name="sentinel_incidents.json",
            mime="application/json",
        )

    # ------------------------------------------------------------------
    # Five Dashboard Sections
    # ------------------------------------------------------------------
    tab1, tab2, tab3, tab4, tab5 = st.tabs([
        "1. Security Overview",
        "2. Network Activity",
        "3. Security Alerts",
        "4. Incident Investigation",
        "5. ML Analytics",
    ])

    # Section 1: Security Overview
    with tab1:
        st.subheader("Security Overview")
        c1, c2, c3, c4 = st.columns(4)
        c1.metric("Total Alerts", int(summary.get("total_alerts", 0)))
        c2.metric("Active Incidents", int(summary.get("active_incidents", 0)))
        c3.metric("High-Risk Incidents", int(summary.get("high_risk_incidents", 0)))
        c4.metric("Processed Flows", int(summary.get("total_flows_processed", 0)))

        ch1, ch2 = st.columns(2)
        by_sev = detections.get("alerts_by_severity", {})
        by_method = detections.get("alerts_by_method", {})
        with ch1:
            if by_sev:
                fig = px.bar(
                    x=list(by_sev.keys()), y=list(by_sev.values()),
                    labels={"x": "Severity", "y": "Alert Count"},
                    title="Alerts by Severity",
                )
                st.plotly_chart(fig, use_container_width=True)
            else:
                st.caption("No severity breakdown available yet.")
        with ch2:
            if by_method:
                fig = px.bar(
                    x=list(by_method.keys()), y=list(by_method.values()),
                    labels={"x": "Detection Method", "y": "Alert Count"},
                    title="Alerts by Detection Engine",
                )
                st.plotly_chart(fig, use_container_width=True)
            else:
                st.caption("No detection-engine breakdown available yet.")

    # Section 2: Network Activity
    with tab2:
        st.subheader("Network Activity")
        n1, n2, n3 = st.columns(3)
        n1.metric("Events Ingested", int(traffic.get("total_events_ingested", 0)))
        n2.metric("Processed Flows", int(traffic.get("total_flows_processed", 0)))
        n3.metric("Observed Bytes", f"{int(traffic.get('total_bytes_observed', 0)):,}")

        proto_dist = traffic.get("protocol_distribution", {})
        top_src = traffic.get("top_source_ips", [])
        top_dst = traffic.get("top_destination_ips", [])

        p_col, s_col, d_col = st.columns(3)
        with p_col:
            if proto_dist:
                fig = px.pie(
                    names=list(proto_dist.keys()),
                    values=list(proto_dist.values()),
                    title="Protocol Distribution",
                )
                st.plotly_chart(fig, use_container_width=True)
            else:
                st.caption("No protocol telemetry yet.")
        with s_col:
            if top_src:
                df_src = pd.DataFrame(top_src)
                fig = px.bar(df_src, x="events", y="ip", orientation="h", title="Top Source IPs")
                st.plotly_chart(fig, use_container_width=True)
            else:
                st.caption("No source IP telemetry yet.")
        with d_col:
            if top_dst:
                df_dst = pd.DataFrame(top_dst)
                fig = px.bar(df_dst, x="events", y="ip", orientation="h", title="Top Destination IPs")
                st.plotly_chart(fig, use_container_width=True)
            else:
                st.caption("No destination IP telemetry yet.")

    # Section 3: Security Alerts
    with tab3:
        st.subheader("Security Alerts")
        if not alerts:
            st.info("No alerts recorded.")
        else:
            df_alerts = pd.DataFrame(alerts)
            f1, f2 = st.columns(2)
            sev_filter = f1.multiselect(
                "Filter Severity",
                options=sorted(df_alerts["severity"].dropna().unique().tolist()),
                default=sorted(df_alerts["severity"].dropna().unique().tolist()),
            )
            method_filter = f2.multiselect(
                "Filter Detection Method",
                options=sorted(df_alerts["detection_method"].dropna().unique().tolist()),
                default=sorted(df_alerts["detection_method"].dropna().unique().tolist()),
            )
            filtered = df_alerts[
                df_alerts["severity"].isin(sev_filter) & df_alerts["detection_method"].isin(method_filter)
            ]
            display_cols = [
                c for c in [
                    "timestamp", "src_ip", "dest_ip", "dest_port", "proto",
                    "signature", "severity", "detection_method", "confidence"
                ]
                if c in filtered.columns
            ]
            st.dataframe(filtered[display_cols], use_container_width=True, hide_index=True)

            selected_aid = st.selectbox("Inspect Alert Evidence", options=filtered["alert_id"].tolist()) if not filtered.empty else None
            if selected_aid:
                match = next((a for a in alerts if a["alert_id"] == selected_aid), None)
                if match:
                    st.json(match.get("evidence", {}))

    # Section 4: Incident Investigation
    with tab4:
        st.subheader("Incident Investigation")
        if not incidents:
            st.info("No correlated incidents recorded.")
        else:
            inc_labels = {
                f"{i['incident_id']} | {i['severity'].upper()} | {i['detection_category']} | risk={i['risk_score']}": i
                for i in incidents
            }
            chosen_key = st.selectbox("Select Incident", options=list(inc_labels.keys()))
            inc = inc_labels[chosen_key]
            rb = inc.get("risk_breakdown", {})

            m1, m2, m3, m4 = st.columns(4)
            m1.metric("Risk Score", f"{inc.get('risk_score', 0)} / 100")
            m2.metric("Severity", str(inc.get("severity", "unknown")).upper())
            m3.metric("Status", str(inc.get("status", "open")).upper())
            m4.metric("Signal Coverage", f"{float(rb.get('signal_coverage', 0)) * 100:.0f}%")

            st.markdown(
                f"**Source IP:** `{inc.get('src_ip')}` → **Destination IP:** `{inc.get('dest_ip')}` | "
                f"**Methods:** `{', '.join(inc.get('detection_methods', []))}` | "
                f"**Missing Signals:** `{rb.get('missing_signals', [])}`"
            )

            # Risk component breakdown chart
            comp_df = pd.DataFrame([
                {"component": "Signature (S, 0.35)", "score": rb.get("signature_score") or 0.0, "evaluated": rb.get("signature_score") is not None},
                {"component": "Behavioral (B, 0.30)", "score": rb.get("behavioral_score") or 0.0, "evaluated": rb.get("behavioral_score") is not None},
                {"component": "ML (M, 0.25)", "score": rb.get("ml_score") or 0.0, "evaluated": rb.get("ml_score") is not None},
                {"component": "Context (C, 0.10)", "score": rb.get("context_score") or 0.0, "evaluated": rb.get("context_score") is not None},
            ])
            st.plotly_chart(
                px.bar(comp_df, x="component", y="score", color="evaluated", title="Weighted Risk Components (0-100)"),
                use_container_width=True,
            )

            # Related alerts & Timeline
            rel_ids = set(inc.get("related_alert_ids", []))
            rel_alerts = [a for a in alerts if a.get("alert_id") in rel_ids]
            if rel_alerts:
                st.markdown("**Related Alerts & Timeline**")
                df_rel = pd.DataFrame(rel_alerts)
                fig_tl = px.scatter(
                    df_rel,
                    x="timestamp",
                    y="detection_method",
                    color="severity",
                    hover_data=["signature", "raw_severity_score"],
                    title="Incident Alert Timeline",
                )
                st.plotly_chart(fig_tl, use_container_width=True)
                st.dataframe(
                    df_rel[[c for c in ["alert_id", "timestamp", "detection_method", "signature", "severity", "raw_severity_score"] if c in df_rel.columns]],
                    use_container_width=True,
                    hide_index=True,
                )

            with st.expander("Incident Evidence Payload"):
                st.json(inc.get("evidence", {}))

            st.markdown("**Investigation Notes & Triage**")
            for note in inc.get("notes", []):
                st.write(f"- {note}")

            with st.form(key=f"triage_{inc['incident_id']}"):
                new_status = st.selectbox(
                    "Update Status",
                    options=["open", "investigating", "resolved", "false_positive"],
                    index=["open", "investigating", "resolved", "false_positive"].index(inc.get("status", "open")),
                )
                new_note = st.text_input("Add Investigation Note")
                submitted = st.form_submit_button("Save Triage Update", disabled=is_demo)
                if submitted and not is_demo:
                    _, err = api_request(
                        "PATCH",
                        api_url,
                        f"/api/incidents/{inc['incident_id']}",
                        json={"status": new_status, "note": new_note or None},
                    )
                    if err:
                        st.error(err)
                    else:
                        st.success("Incident updated.")
                        st.rerun()

    # Section 5: ML Analytics
    with tab5:
        st.subheader("ML Analytics (CIC-IDS2017 Pipeline)")
        st.info(
            "**Architectural Note:** Dataset-based ML evaluation uses CICFlowMeter features from CIC-IDS2017 CSVs "
            "and is kept separate from Suricata PCAP detection in v1."
        )
        if not ml_data:
            st.warning("No `reports/ml_evaluation.json` found. Run `notebooks/06_ml_training.ipynb` first.")
        else:
            if ml_data.get("is_synthetic_smoke_test", False):
                st.warning("**SYNTHETIC SMOKE-TEST DATA:** Metrics below verify the ML pipeline on synthetic CIC-schema flows, not real CIC-IDS2017 accuracy.")
            else:
                st.success(f"Evaluated on CIC-IDS2017 CSV dataset (`split_strategy={ml_data.get('split_strategy')}`).")

            rf = ml_data.get("random_forest", {})
            k1, k2, k3, k4, k5 = st.columns(5)
            k1.metric("Accuracy", f"{rf.get('accuracy', 0):.4f}")
            k2.metric("Macro Precision", f"{rf.get('macro_precision', 0):.4f}")
            k3.metric("Macro Recall", f"{rf.get('macro_recall', 0):.4f}")
            k4.metric("Macro F1", f"{rf.get('macro_f1', 0):.4f}")
            fpr_val = rf.get("benign_as_attack_fpr")
            k5.metric("Benign FPR", f"{fpr_val:.4f}" if fpr_val is not None else "N/A")

            c_cm, c_imp = st.columns(2)
            with c_cm:
                cm = rf.get("confusion_matrix", [])
                classes = rf.get("class_names", [])
                if cm and classes:
                    fig_cm = go.Figure(
                        data=go.Heatmap(z=cm, x=classes, y=classes, colorscale="Blues", text=cm, texttemplate="%{text}")
                    )
                    fig_cm.update_layout(title="Confusion Matrix", xaxis_title="Predicted", yaxis_title="True")
                    st.plotly_chart(fig_cm, use_container_width=True)
            with c_imp:
                imps = rf.get("feature_importances", [])[:12]
                if imps:
                    df_imp = pd.DataFrame(imps).iloc[::-1]
                    st.plotly_chart(
                        px.bar(df_imp, x="importance", y="feature", orientation="h", title="Top Feature Importances"),
                        use_container_width=True,
                    )

            rep = rf.get("classification_report", {})
            per_cls = []
            for cls_name in classes:
                if cls_name in rep:
                    per_cls.append({
                        "class": cls_name,
                        "precision": round(rep[cls_name]["precision"], 4),
                        "recall": round(rep[cls_name]["recall"], 4),
                        "f1_score": round(rep[cls_name]["f1-score"], 4),
                        "support": int(rep[cls_name]["support"]),
                    })
            if per_cls:
                df_cls = pd.DataFrame(per_cls)
                c_pr, c_dist = st.columns(2)
                with c_pr:
                    st.plotly_chart(
                        px.bar(df_cls, x="class", y=["precision", "recall", "f1_score"], barmode="group", title="Per-Class Precision, Recall & F1"),
                        use_container_width=True,
                    )
                with c_dist:
                    st.plotly_chart(
                        px.pie(df_cls, names="class", values="support", title="Test Class Distribution"),
                        use_container_width=True,
                    )
                st.dataframe(df_cls, use_container_width=True, hide_index=True)

            if ml_data.get("isolation_forest"):
                with st.expander("Optional Experiment: Isolation Forest (Unsupervised BENIGN Baseline)"):
                    st.json(ml_data["isolation_forest"])


if __name__ == "__main__":
    main()
