"""
dashboard/pages/04_detections.py
==================================
Detection Rules & Alerts Page

Shows all 9 Sigma rules with their detection logic, severity, and whether
they fired during the attack run (from correlation_report.json).

Also shows a Plotly bar chart of alerts by kill chain phase.
"""

import json
from pathlib import Path

import pandas as pd
import plotly.express as px
import streamlit as st

st.set_page_config(page_title="Detections", page_icon="🛡", layout="wide")
st.title("Detection Engineering — Sigma Rules & Alerts")

SIGMA_DIR    = Path(__file__).parent.parent.parent / "detection" / "rules" / "sigma"
CORR_PATH    = Path(__file__).parent.parent.parent / "reporting" / "output" / "correlation_report.json"

tab1, tab2 = st.tabs(["Sigma Rules", "Alert Analysis"])

# ---- Sigma Rules catalog ----
with tab1:
    st.subheader("Detection Rules Library")
    st.markdown(
        "Each rule covers a specific MITRE ATT&CK technique. Rules are written in "
        "[Sigma format](https://sigmahq.io/) and translated to both ELK KQL and Splunk SPL."
    )

    sigma_files = sorted(SIGMA_DIR.glob("*.yml")) if SIGMA_DIR.exists() else []
    if not sigma_files:
        st.warning("No Sigma rules found.")
    else:
        SEVERITY_COLORS = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "🔵"}
        for f in sigma_files:
            content = f.read_text()
            # Extract basic metadata from YAML without importing pyyaml
            title    = next((l.split(":", 1)[1].strip() for l in content.splitlines() if l.startswith("title:")), f.stem)
            level    = next((l.split(":", 1)[1].strip() for l in content.splitlines() if l.startswith("level:")), "medium")
            tech_id  = f.stem.split("_")[0]
            icon     = SEVERITY_COLORS.get(level, "⚪")

            with st.expander(f"{icon} `{tech_id}` — {title} ({level.upper()})"):
                st.code(content, language="yaml")

# ---- Alert Analysis ----
with tab2:
    st.subheader("Alert Correlation Results")
    if CORR_PATH.exists():
        clusters = json.loads(CORR_PATH.read_text())
        if not clusters:
            st.info("No alert clusters. Run the correlator after a live attack run.")
        else:
            # Overview
            total_alerts = sum(c["total_alerts"] for c in clusters)
            st.metric("Total Correlated Alerts", total_alerts)

            # Phase distribution chart
            phase_counts: dict = {}
            for cluster in clusters:
                for alert in cluster.get("alerts", []):
                    phase = alert.get("kill_chain_phase", "Unknown")
                    phase_counts[phase] = phase_counts.get(phase, 0) + 1

            if phase_counts:
                df_phases = pd.DataFrame(
                    [{"Phase": k, "Alerts": v} for k, v in phase_counts.items()]
                )
                fig = px.bar(
                    df_phases, x="Phase", y="Alerts",
                    title="Alert Distribution by Kill Chain Phase",
                    color="Phase",
                    color_discrete_sequence=px.colors.qualitative.Bold,
                )
                fig.update_layout(showlegend=False)
                st.plotly_chart(fig, use_container_width=True)

            # Alert table
            st.markdown("#### All Alerts")
            rows = []
            for cluster in clusters:
                for alert in cluster.get("alerts", []):
                    rows.append({
                        "Timestamp":    alert.get("timestamp", "")[:19],
                        "Phase":        alert.get("kill_chain_phase", ""),
                        "Technique":    alert.get("technique_id", ""),
                        "Severity":     alert.get("severity", ""),
                        "Confidence %": alert.get("confidence", 0),
                        "Source":       alert.get("source", ""),
                        "Signature":    alert.get("signature", "")[:70],
                        "Src IP":       alert.get("src_ip", ""),
                    })
            if rows:
                df = pd.DataFrame(rows)
                st.dataframe(df, use_container_width=True, hide_index=True)
    else:
        st.info("No correlation report found. Run the full chain first.")
