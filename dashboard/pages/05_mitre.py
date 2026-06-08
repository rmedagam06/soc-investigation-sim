"""
dashboard/pages/05_mitre.py
=============================
MITRE ATT&CK Coverage Heatmap

Embeds the MITRE ATT&CK Navigator with the auto-generated layer JSON.
Shows which techniques were used (red), detected (green), or missed (yellow).

Also provides a manual import link for recruiters to load the layer
into the public Navigator at attack.mitre.org.
"""

import json
from pathlib import Path

import streamlit as st
import streamlit.components.v1 as components

st.set_page_config(page_title="MITRE Coverage", page_icon="🎯", layout="wide")
st.title("MITRE ATT&CK Coverage Heatmap")

LAYER_PATH = Path(__file__).parent.parent.parent / "reporting" / "output" / "mitre_layer.json"

st.markdown("""
The MITRE ATT&CK Navigator layer below shows which techniques were exercised
in this simulation and how well the detection layer covered them.

**Color legend:**
- 🔴 **Red**: Attacker used — NOT detected
- 🟢 **Green**: Attacker used — detected in real-time
- 🟡 **Yellow**: Detected post-hoc only
""")

if LAYER_PATH.exists():
    layer_data = json.loads(LAYER_PATH.read_text())
    techniques = layer_data.get("techniques", [])

    col1, col2, col3 = st.columns(3)
    detected     = [t for t in techniques if t["color"] == "#2ca02c"]
    missed       = [t for t in techniques if t["color"] == "#d62728"]
    late         = [t for t in techniques if t["color"] == "#ffff00"]

    col1.metric("Detected in Real-Time", len(detected))
    col2.metric("Missed / Undetected",   len(missed))
    col3.metric("Detected Post-Hoc",     len(late))

    detection_rate = round(len(detected) / max(len(techniques), 1) * 100)
    st.progress(detection_rate / 100, text=f"Detection Coverage: {detection_rate}%")

    st.markdown("---")
    st.markdown("### Technique Breakdown")
    for t in techniques:
        icon = {"#2ca02c": "✅", "#d62728": "❌", "#ffff00": "⚠️"}.get(t["color"], "⚪")
        tech_id = t["techniqueID"]
        url = f"https://attack.mitre.org/techniques/{tech_id.replace('.', '/')}/"
        st.markdown(f"{icon} [`{tech_id}`]({url}) — {t.get('comment', '')}")

    st.markdown("---")
    st.markdown("### Import into ATT&CK Navigator")
    st.markdown(
        "1. Go to [attack.mitre.org/versions/v14/navigator/](https://mitre-attack.github.io/attack-navigator/)\n"
        "2. Click **Open Existing Layer** → **Upload from Local**\n"
        "3. Upload `reporting/output/mitre_layer.json`"
    )

    with st.expander("View raw mitre_layer.json"):
        st.json(layer_data)
else:
    st.info(
        "No ATT&CK Navigator layer found. Run `python run.py` to generate it, "
        "or ensure the attack chain has completed at least once."
    )
