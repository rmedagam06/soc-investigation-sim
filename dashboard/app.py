"""
dashboard/app.py
=================
Streamlit Live Demo Dashboard

Main entry point for the Streamlit dashboard. Run with:
  streamlit run dashboard/app.py

Pages:
  01_overview.py   — Attack chain flowchart + key stats
  02_timeline.py   — Embedded interactive vis.js timeline
  03_evidence.py   — PCAP excerpts, log snippets, screenshots
  04_detections.py — Sigma rule matches + alert severity table
  05_mitre.py      — ATT&CK Navigator heatmap embed

This file just sets up the shared page config and navigation.
Streamlit's multi-page app system automatically discovers pages/ subdirectory.
"""

import streamlit as st

st.set_page_config(
    page_title="SOC Investigation Simulation",
    page_icon="🔍",
    layout="wide",
    initial_sidebar_state="expanded",
)

st.title("SOC Investigation Simulation")
st.markdown("""
**End-to-End SOC Investigation Simulation** — A complete attack chain from port scan
to data exfiltration, with full SIEM integration, Sigma detection rules, and automated
incident reporting.

Use the sidebar to navigate between investigation views.

---
""")

# Quick stats from timeline JSON (if available)
from pathlib import Path
import json

TIMELINE_PATH = Path(__file__).parent.parent / "reporting" / "output" / "timeline.json"

if TIMELINE_PATH.exists():
    data = json.loads(TIMELINE_PATH.read_text())
    meta = data.get("meta", {})

    col1, col2, col3, col4, col5 = st.columns(5)
    col1.metric("Attack Duration", f"{meta.get('attack_duration_s', 0):.0f}s")
    col2.metric("Events Recorded", meta.get("total_events", "—"))
    col3.metric("Techniques Used", len(meta.get("techniques", [])))
    col4.metric("Kill Chain Phases", len(meta.get("phases", [])))
    col5.metric("Attacker IP", meta.get("attacker_ip", "—"))

    st.markdown("---")
    st.markdown("### Kill Chain Phase Summary")

    phase_colors = {
        "Reconnaissance":       "🔵",
        "Initial Access":       "🔴",
        "Execution":            "🟠",
        "Privilege Escalation": "🟡",
        "Lateral Movement":     "🟢",
        "Persistence":          "🔵",
        "Exfiltration":         "🟣",
        "Impact":               "⚫",
    }

    for pw in data.get("phase_windows", []):
        icon = phase_colors.get(pw["phase"], "⚪")
        st.markdown(
            f"{icon} **{pw['phase']}** — "
            f"Technique: `{pw['primary_technique']}` | "
            f"Events: {pw['event_count']} | "
            f"First: {pw['first_seen'][:19]}"
        )
else:
    st.info(
        "No timeline data found. Run `python run.py` to execute the full attack chain "
        "and generate all artifacts."
    )
    st.code("python run.py", language="bash")
