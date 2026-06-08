"""
dashboard/pages/01_overview.py
================================
Attack Chain Overview Page

Displays:
  - Visual kill chain flowchart (Mermaid diagram embedded via HTML)
  - Key statistics: time-to-shell, total events, techniques, phases
  - Phase timeline table with start/end times
"""

import json
from pathlib import Path

import streamlit as st

st.set_page_config(page_title="Overview", page_icon="📊", layout="wide")
st.title("Attack Chain Overview")

TIMELINE_PATH = Path(__file__).parent.parent.parent / "reporting" / "output" / "timeline.json"

if not TIMELINE_PATH.exists():
    st.warning("No timeline data. Run `python run.py` first.")
    st.stop()

data = json.loads(TIMELINE_PATH.read_text())
meta = data.get("meta", {})
phase_windows = data.get("phase_windows", [])

# Key metrics
st.subheader("Attack Statistics")
col1, col2, col3, col4 = st.columns(4)
col1.metric("Total Duration", f"{meta.get('attack_duration_s', 0):.0f}s")
col2.metric("Total Events",   meta.get("total_events", 0))
col3.metric("Techniques",     len(meta.get("techniques", [])))
col4.metric("Kill Chain Phases", len(meta.get("phases", [])))

st.markdown("---")

# Kill chain flowchart using Mermaid (rendered via HTML/JS)
st.subheader("Kill Chain Flowchart")
mermaid_steps = " --> ".join(pw["phase"] for pw in phase_windows)
mermaid_diagram = f"""
graph LR
    A[Attacker\\n{meta.get('attacker_ip', '?')}] --> B[Recon\\nNmap Scan]
    B --> C[Exploit\\nvsftpd 2.3.4]
    C --> D[Shell\\nPort 6200]
    D --> E[PrivEsc\\nSUID python3]
    E --> F[Persist\\nCron + SSH Key]
    F --> G[Exfil\\nDNS + HTTP POST]
    G --> H[Target\\n{meta.get('target_ip', '?')}]
"""
st.markdown(f"""
<div class="mermaid">
{mermaid_diagram}
</div>
<script src="https://cdn.jsdelivr.net/npm/mermaid/dist/mermaid.min.js"></script>
<script>mermaid.initialize({{startOnLoad:true, theme:'dark'}});</script>
""", unsafe_allow_html=True)

st.markdown("---")

# Phase details table
st.subheader("Phase Timeline")
import pandas as pd

rows = []
for pw in phase_windows:
    rows.append({
        "Phase":             pw["phase"],
        "Primary Technique": pw["primary_technique"],
        "First Seen":        pw["first_seen"][:19] if pw["first_seen"] else "—",
        "Last Seen":         pw["last_seen"][:19] if pw["last_seen"] else "—",
        "Events":            pw["event_count"],
    })

if rows:
    df = pd.DataFrame(rows)
    st.dataframe(df, use_container_width=True, hide_index=True)

# MITRE techniques list
st.subheader("MITRE ATT&CK Techniques Observed")
techniques = meta.get("techniques", [])
cols = st.columns(3)
for i, tech in enumerate(techniques):
    cols[i % 3].markdown(f"[`{tech}`](https://attack.mitre.org/techniques/{tech.replace('.', '/')})")
