from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import requests
import streamlit as st

st.set_page_config(page_title="SENTINEL NIDS Dashboard", page_icon="🛡️", layout="wide", initial_sidebar_state="expanded")

API_URL = "http://127.0.0.1:8000"


def api_call(mth: str, url: str, pth: str, tout: int = 30, **kw: Any) -> Tuple[Optional[Any], Optional[str]]:
    u = f"{url.rstrip('/')}{pth}"
    try:
        r = requests.request(method=mth, url=u, timeout=tout, **kw)
        if r.status_code >= 400:
            try:
                err = r.json().get("detail", r.text)
            except Exception:
                err = r.text
            return None, f"HTTP {r.status_code}: {err}"
        return r.json(), None
    except requests.RequestException as e:
        return None, f"Connection error ({u}): {e}"


def demo_data() -> Dict[str, Any]:
    return {
        "summary": {
            "total_events_ingested": 24,
            "events_in_memory": 24,
            "total_flows_processed": 20,
            "total_alerts": 3,
            "total_incidents": 2,
            "active_incidents": 2,
            "high_risk_incidents": 1,
            "last_run": {"source": "DEMO_FIXTURE_ONLY", "events_added": 24, "alerts_generated": 3, "processing_seconds": 0.12},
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
            "top_source_ips": [{"ip": "203.0.113.50", "events": 17}, {"ip": "192.168.1.20", "events": 7}],
            "top_destination_ips": [{"ip": "192.168.1.10", "events": 17}, {"ip": "198.51.100.10", "events": 5}, {"ip": "192.0.2.53", "events": 2}],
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


def make_report(sm: Dict[str, Any], incs: List[Dict[str, Any]], demo: bool) -> str:
    lns = [
        "# SENTINEL Incident Analysis Report",
        f"- **Generated (UTC):** {datetime.now(timezone.utc).isoformat()}",
        f"- **Data Origin:** {'DEMONSTRATION FIXTURE (NOT REAL CAPTURE)' if demo else 'Actual Backend Analysis'}",
        f"- **Processed Flows:** {sm.get('total_flows_processed', 0)}",
        f"- **Total Alerts:** {sm.get('total_alerts', 0)}",
        f"- **Total Incidents:** {sm.get('total_incidents', 0)}",
        "",
        "## Correlated Incidents",
    ]
    if not incs:
        lns.append("_No incidents recorded._")
    for i in incs:
        lns.extend([
            f"### {i.get('incident_id')} — {i.get('detection_category')} ({str(i.get('severity')).upper()})",
            f"- **Source IP:** `{i.get('src_ip')}` -> **Destination IP:** `{i.get('dest_ip')}`",
            f"- **Risk Score:** {i.get('risk_score')} / 100 | **Status:** {i.get('status')}",
            f"- **Detection Methods:** {', '.join(i.get('detection_methods', []))}",
            f"- **Window:** {i.get('first_observed')} to {i.get('last_observed')}",
            f"- **Notes:** {i.get('notes', [])}",
            "",
        ])
    return "\n".join(lns)


def main() -> None:
    if "demo_mode" not in st.session_state:
        st.session_state["demo_mode"] = False
    if "last_status" not in st.session_state:
        st.session_state["last_status"] = None

    st.title("🛡️ SENTINEL — Network Intrusion & Threat Analysis Dashboard")
    st.caption("Hybrid Signature-Based, Behavioral, and ML-Assisted Network Threat Prioritization")

    with st.sidebar:
        st.header("Control Panel")
        url = st.text_input("FastAPI Backend URL", value=API_URL)
        hlth, h_err = api_call("GET", url, "/api/health", tout=5)

        if hlth:
            st.success(f"Backend Connected (v{hlth.get('version')})")
            st.caption(f"Suricata: {'Ready' if hlth.get('suricata_available') else 'Unavailable'} | Ephemeral session memory")
        else:
            st.error("Backend Unreachable")
            st.caption(h_err or "Start FastAPI with uvicorn sentinel.api.main:app")

        st.divider()
        st.subheader("PCAP Analysis")
        use_beh = st.checkbox("Enable Behavioral Detection", value=True)

        p_res, _ = api_call("GET", url, "/api/pcaps", tout=5) if hlth else (None, None)
        pcaps = (p_res or {}).get("pcaps", [])

        sel = st.selectbox("Select existing PCAP", options=["-- Select PCAP --"] + pcaps)
        if st.button("Analyze Selected PCAP", disabled=(sel == "-- Select PCAP --" or not hlth)):
            with st.spinner(f"Analyzing {sel}..."):
                res, err = api_call("POST", url, "/api/process-pcap", tout=90, data={"pcap_name": sel, "include_behavioral": str(use_beh).lower()})
            if err:
                st.session_state["last_status"] = ("error", err)
            else:
                st.session_state["demo_mode"] = False
                st.session_state["last_status"] = ("success", f"Processed {res['source']}: +{res['events_added']} events, {res['alerts_generated']} alerts in {res['processing_seconds']}s.")
                st.rerun()

        up = st.file_uploader("Or upload a PCAP (.pcap / .pcapng)", type=["pcap", "pcapng"])
        if st.button("Upload & Analyze PCAP", disabled=(up is None or not hlth)):
            with st.spinner(f"Uploading and analyzing {up.name}..."):
                res, err = api_call(
                    "POST", url, "/api/process-pcap", tout=90,
                    files={"file": (up.name, up.getvalue(), "application/vnd.tcpdump.pcap")},
                    data={"include_behavioral": str(use_beh).lower()},
                )
            if err:
                st.session_state["last_status"] = ("error", err)
            else:
                st.session_state["demo_mode"] = False
                st.session_state["last_status"] = ("success", f"Processed {res['source']}: +{res['events_added']} events, {res['alerts_generated']} alerts in {res['processing_seconds']}s.")
                st.rerun()

        if st.session_state["last_status"]:
            k, msg = st.session_state["last_status"]
            st.success(msg) if k == "success" else st.error(msg)

        st.divider()
        st.subheader("Data Mode & State")
        c1, c2 = st.columns(2)
        with c1:
            if st.button("Demo Preview"):
                st.session_state["demo_mode"] = True
                st.rerun()
        with c2:
            if st.button("Live Backend"):
                st.session_state["demo_mode"] = False
                st.rerun()

        if st.button("Reset In-Memory State", disabled=not hlth):
            _, err = api_call("POST", url, "/api/reset", tout=10)
            if err:
                st.error(err)
            else:
                st.session_state["demo_mode"] = False
                st.session_state["last_status"] = ("success", "In-memory store cleared.")
                st.rerun()

    demo = bool(st.session_state["demo_mode"])
    if demo:
        st.warning("**DEMONSTRATION MODE ACTIVE:** Displaying static synthetic preview data. Switch to **Live Backend** and process a PCAP for real results.")
        d = demo_data()
        sm, det, trf, als, incs = d["summary"], d["detections"], d["traffic"], d["alerts"], d["incidents"]
        ml, _ = api_call("GET", url, "/api/analytics/ml", tout=5) if hlth else (None, None)
    else:
        if not hlth:
            st.error("FastAPI backend is not reachable. Start the backend or click **Demo Preview** in the sidebar.")
            return
        sm, _ = api_call("GET", url, "/api/analytics/summary", tout=10)
        det, _ = api_call("GET", url, "/api/analytics/detections", tout=10)
        trf, _ = api_call("GET", url, "/api/traffic/stats", tout=10)
        al_r, _ = api_call("GET", url, "/api/alerts?limit=500", tout=10)
        in_r, _ = api_call("GET", url, "/api/incidents?limit=200", tout=10)
        ml, _ = api_call("GET", url, "/api/analytics/ml", tout=10)

        sm, det, trf = sm or {}, det or {}, trf or {}
        als = (al_r or {}).get("alerts", [])
        incs = (in_r or {}).get("incidents", [])
        src = sm.get("last_run", {}).get("source")
        st.info(f"**ACTUAL ANALYSIS RESULTS** — Latest source: `{src}`" if src else "**ACTUAL ANALYSIS MODE** — Store is empty. Select or upload a PCAP in the sidebar.")

    with st.sidebar:
        st.divider()
        st.subheader("Downloadable Reports")
        st.download_button("Download Incident Report (.md)", data=make_report(sm, incs, demo), file_name="sentinel_incident_report.md", mime="text/markdown")
        st.download_button("Download Incidents (.json)", data=json.dumps({"is_demo": demo, "summary": sm, "incidents": incs}, indent=2), file_name="sentinel_incidents.json", mime="application/json")

    t1, t2, t3, t4, t5 = st.tabs([
        "1. Security Overview",
        "2. Network Activity",
        "3. Security Alerts",
        "4. Incident Investigation",
        "5. ML Analytics",
    ])

    with t1:
        st.subheader("Security Overview")
        k1, k2, k3, k4 = st.columns(4)
        k1.metric("Total Alerts", int(sm.get("total_alerts", 0)))
        k2.metric("Active Incidents", int(sm.get("active_incidents", 0)))
        k3.metric("High-Risk Incidents", int(sm.get("high_risk_incidents", 0)))
        k4.metric("Processed Flows", int(sm.get("total_flows_processed", 0)))

        c1, c2 = st.columns(2)
        sev_d = det.get("alerts_by_severity", {})
        mth_d = det.get("alerts_by_method", {})
        with c1:
            if sev_d:
                st.plotly_chart(px.bar(x=list(sev_d.keys()), y=list(sev_d.values()), labels={"x": "Severity", "y": "Alert Count"}, title="Alerts by Severity"), use_container_width=True)
            else:
                st.caption("No severity breakdown available yet.")
        with c2:
            if mth_d:
                st.plotly_chart(px.bar(x=list(mth_d.keys()), y=list(mth_d.values()), labels={"x": "Detection Method", "y": "Alert Count"}, title="Alerts by Detection Engine"), use_container_width=True)
            else:
                st.caption("No detection-engine breakdown available yet.")

    with t2:
        st.subheader("Network Activity")
        n1, n2, n3 = st.columns(3)
        n1.metric("Events Ingested", int(trf.get("total_events_ingested", 0)))
        n2.metric("Processed Flows", int(trf.get("total_flows_processed", 0)))
        n3.metric("Observed Bytes", f"{int(trf.get('total_bytes_observed', 0)):,}")

        prt = trf.get("protocol_distribution", {})
        tsrc = trf.get("top_source_ips", [])
        tdst = trf.get("top_destination_ips", [])
        c1, c2, c3 = st.columns(3)
        with c1:
            if prt:
                st.plotly_chart(px.pie(names=list(prt.keys()), values=list(prt.values()), title="Protocol Distribution"), use_container_width=True)
            else:
                st.caption("No protocol telemetry yet.")
        with c2:
            if tsrc:
                st.plotly_chart(px.bar(pd.DataFrame(tsrc), x="events", y="ip", orientation="h", title="Top Source IPs"), use_container_width=True)
            else:
                st.caption("No source IP telemetry yet.")
        with c3:
            if tdst:
                st.plotly_chart(px.bar(pd.DataFrame(tdst), x="events", y="ip", orientation="h", title="Top Destination IPs"), use_container_width=True)
            else:
                st.caption("No destination IP telemetry yet.")

    with t3:
        st.subheader("Security Alerts")
        if not als:
            st.info("No alerts recorded.")
        else:
            df = pd.DataFrame(als)
            f1, f2 = st.columns(2)
            sv_f = f1.multiselect("Filter Severity", options=sorted(df["severity"].dropna().unique().tolist()), default=sorted(df["severity"].dropna().unique().tolist()))
            mt_f = f2.multiselect("Filter Detection Method", options=sorted(df["detection_method"].dropna().unique().tolist()), default=sorted(df["detection_method"].dropna().unique().tolist()))
            sub = df[df["severity"].isin(sv_f) & df["detection_method"].isin(mt_f)]
            cols = [c for c in ["timestamp", "src_ip", "dest_ip", "dest_port", "proto", "signature", "severity", "detection_method", "confidence"] if c in sub.columns]
            st.dataframe(sub[cols], use_container_width=True, hide_index=True)

            aid = st.selectbox("Inspect Alert Evidence", options=sub["alert_id"].tolist()) if not sub.empty else None
            if aid:
                hit = next((a for a in als if a["alert_id"] == aid), None)
                if hit:
                    st.json(hit.get("evidence", {}))

    with t4:
        st.subheader("Incident Investigation")
        if not incs:
            st.info("No correlated incidents recorded.")
        else:
            lbls = {f"{i['incident_id']} | {i['severity'].upper()} | {i['detection_category']} | risk={i['risk_score']}": i for i in incs}
            inc = lbls[st.selectbox("Select Incident", options=list(lbls.keys()))]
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

            cdf = pd.DataFrame([
                {"component": "Signature (S, 0.35)", "score": rb.get("signature_score") or 0.0, "evaluated": rb.get("signature_score") is not None},
                {"component": "Behavioral (B, 0.30)", "score": rb.get("behavioral_score") or 0.0, "evaluated": rb.get("behavioral_score") is not None},
                {"component": "ML (M, 0.25)", "score": rb.get("ml_score") or 0.0, "evaluated": rb.get("ml_score") is not None},
                {"component": "Context (C, 0.10)", "score": rb.get("context_score") or 0.0, "evaluated": rb.get("context_score") is not None},
            ])
            st.plotly_chart(px.bar(cdf, x="component", y="score", color="evaluated", title="Weighted Risk Components (0-100)"), use_container_width=True)

            rids = set(inc.get("related_alert_ids", []))
            rals = [a for a in als if a.get("alert_id") in rids]
            if rals:
                st.markdown("**Related Alerts & Timeline**")
                rdf = pd.DataFrame(rals)
                st.plotly_chart(px.scatter(rdf, x="timestamp", y="detection_method", color="severity", hover_data=["signature", "raw_severity_score"], title="Incident Alert Timeline"), use_container_width=True)
                st.dataframe(rdf[[c for c in ["alert_id", "timestamp", "detection_method", "signature", "severity", "raw_severity_score"] if c in rdf.columns]], use_container_width=True, hide_index=True)

            with st.expander("Incident Evidence Payload"):
                st.json(inc.get("evidence", {}))

            st.markdown("**Investigation Notes & Triage**")
            for nt in inc.get("notes", []):
                st.write(f"- {nt}")

            with st.form(key=f"triage_{inc['incident_id']}"):
                st_opts = ["open", "investigating", "resolved", "false_positive"]
                nst = st.selectbox("Update Status", options=st_opts, index=st_opts.index(inc.get("status", "open")))
                nnt = st.text_input("Add Investigation Note")
                if st.form_submit_button("Save Triage Update", disabled=demo) and not demo:
                    _, err = api_call("PATCH", url, f"/api/incidents/{inc['incident_id']}", json={"status": nst, "note": nnt or None})
                    if err:
                        st.error(err)
                    else:
                        st.success("Incident updated.")
                        st.rerun()

    with t5:
        st.subheader("ML Analytics (CIC-IDS2017 Pipeline)")
        st.info("**Architectural Note:** Dataset ML evaluation uses CICFlowMeter features and stays separate from Suricata PCAP detection in v1.")
        if not ml:
            st.warning("No `reports/ml_evaluation.json` found. Run ML training first.")
        else:
            if ml.get("is_synthetic_smoke_test", False):
                st.warning("**SYNTHETIC SMOKE-TEST DATA:** Metrics verify pipeline code only, not real CIC-IDS2017 accuracy.")
            else:
                st.success(f"Evaluated on CIC-IDS2017 CSV dataset (`split_strategy={ml.get('split_strategy')}`).")

            rf = ml.get("random_forest", {})
            k1, k2, k3, k4, k5 = st.columns(5)
            k1.metric("Accuracy", f"{rf.get('accuracy', 0):.4f}")
            k2.metric("Macro Precision", f"{rf.get('macro_precision', 0):.4f}")
            k3.metric("Macro Recall", f"{rf.get('macro_recall', 0):.4f}")
            k4.metric("Macro F1", f"{rf.get('macro_f1', 0):.4f}")
            fpr = rf.get("benign_as_attack_fpr")
            k5.metric("Benign FPR", f"{fpr:.4f}" if fpr is not None else "N/A")

            c1, c2 = st.columns(2)
            cm, cls = rf.get("confusion_matrix", []), rf.get("class_names", [])
            with c1:
                if cm and cls:
                    fig = go.Figure(data=go.Heatmap(z=cm, x=cls, y=cls, colorscale="Blues", text=cm, texttemplate="%{text}"))
                    fig.update_layout(title="Confusion Matrix", xaxis_title="Predicted", yaxis_title="True")
                    st.plotly_chart(fig, use_container_width=True)
            with c2:
                imp = rf.get("feature_importances", [])[:12]
                if imp:
                    st.plotly_chart(px.bar(pd.DataFrame(imp).iloc[::-1], x="importance", y="feature", orientation="h", title="Top Feature Importances"), use_container_width=True)

            rep = rf.get("classification_report", {})
            rows = [
                {"class": c, "precision": round(rep[c]["precision"], 4), "recall": round(rep[c]["recall"], 4), "f1_score": round(rep[c]["f1-score"], 4), "support": int(rep[c]["support"])}
                for c in cls if c in rep
            ]
            if rows:
                cdf = pd.DataFrame(rows)
                p1, p2 = st.columns(2)
                with p1:
                    st.plotly_chart(px.bar(cdf, x="class", y=["precision", "recall", "f1_score"], barmode="group", title="Per-Class Precision, Recall & F1"), use_container_width=True)
                with p2:
                    st.plotly_chart(px.pie(cdf, names="class", values="support", title="Test Class Distribution"), use_container_width=True)
                st.dataframe(cdf, use_container_width=True, hide_index=True)

            if ml.get("isolation_forest"):
                with st.expander("Optional Experiment: Isolation Forest (Unsupervised BENIGN Baseline)"):
                    st.json(ml["isolation_forest"])


if __name__ == "__main__":
    main()
