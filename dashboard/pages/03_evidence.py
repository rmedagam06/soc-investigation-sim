"""
dashboard/pages/03_evidence.py
================================
Evidence Gallery Page

Shows key forensic artifacts from the attack run:
  - IOC report (attacker IPs, DNS tunneling domains, TTPs)
  - PCAP file availability + key extracted events
  - Screenshots from evidence/ directory
  - Raw attack event log preview
"""

import json
from pathlib import Path

import streamlit as st

st.set_page_config(page_title="Evidence Gallery", page_icon="🔬", layout="wide")
st.title("Evidence Gallery")

IOC_PATH         = Path(__file__).parent.parent.parent / "reporting" / "output" / "ioc_report.json"
ATTACK_LOG_PATH  = Path(__file__).parent.parent.parent / "attack" / "attack_events.ndjson"
PCAP_DIR         = Path(__file__).parent.parent.parent / "detection" / "capture" / "evidence"
SCREENSHOTS_DIR  = Path(__file__).parent.parent / "assets" / "evidence"

tab1, tab2, tab3, tab4 = st.tabs(["IOCs", "Attack Log", "PCAP Files", "Screenshots"])

# ---- IOC Report ----
with tab1:
    st.subheader("Indicators of Compromise")
    if IOC_PATH.exists():
        iocs = json.loads(IOC_PATH.read_text())

        st.markdown("#### Attacker IPs")
        attacker_ips = [i for i in iocs.get("ips", []) if i.get("role") == "attacker"]
        for ip in attacker_ips:
            rep = ip.get("reputation", {})
            abuse_score = rep.get("abuseipdb", {}).get("confidence_score", "N/A")
            with st.expander(f"🔴 {ip['ip']} — {ip['connection_count']} connections"):
                st.json(ip)

        st.markdown("#### DNS Tunneling Indicators")
        dns_tunnel = [d for d in iocs.get("domains", []) if d.get("flag") == "dns_tunneling"]
        if dns_tunnel:
            for d in dns_tunnel[:10]:
                st.code(f"{d['domain']} ({d['query_count']} queries)")
        else:
            st.info("No DNS tunneling indicators detected.")

        st.markdown("#### MITRE ATT&CK TTPs")
        for ttp in iocs.get("ttps", []):
            st.markdown(
                f"**[`{ttp['technique_id']}`](https://attack.mitre.org/techniques/{ttp['technique_id'].replace('.', '/')}/)** "
                f"— {ttp['tactic']} | {ttp['evidence_description'][:100]}"
            )
    else:
        st.warning("IOC report not found. Run `python run.py` first.")

# ---- Attack Event Log ----
with tab2:
    st.subheader("Metasploit Attack Event Log (Ground Truth)")
    if ATTACK_LOG_PATH.exists():
        lines = ATTACK_LOG_PATH.read_text().splitlines()
        st.info(f"{len(lines)} events in attack log")

        events = []
        for line in lines:
            try:
                import json as _json
                events.append(_json.loads(line))
            except Exception:
                pass

        for evt in events[:50]:  # Show first 50
            icon = {"success": "✅", "failure": "❌", "started": "▶️"}.get(evt.get("outcome", ""), "⚪")
            with st.expander(f"{icon} [{evt.get('timestamp', '')[:19]}] {evt.get('technique_id')} — {evt.get('description', '')[:60]}"):
                st.json(evt)
    else:
        st.warning("Attack log not found.")

# ---- PCAP Files ----
with tab3:
    st.subheader("Packet Captures")
    pcaps = list(PCAP_DIR.glob("*.pcap")) if PCAP_DIR.exists() else []
    if pcaps:
        for pcap in pcaps:
            size_mb = pcap.stat().st_size / (1024 * 1024)
            st.markdown(f"📦 **{pcap.name}** — {size_mb:.2f} MB")
        st.info(
            "Load these PCAP files in Wireshark to browse raw packet data. "
            "Filter by: `ip.addr == 172.20.0.5` to see all attacker traffic."
        )
    else:
        st.warning("No PCAP files found. They are generated during a live run.")

# ---- Screenshots ----
with tab4:
    st.subheader("Evidence Screenshots")
    screenshots = list(SCREENSHOTS_DIR.glob("*.png")) + list(SCREENSHOTS_DIR.glob("*.jpg")) if SCREENSHOTS_DIR.exists() else []
    if screenshots:
        cols = st.columns(2)
        for i, img in enumerate(screenshots):
            cols[i % 2].image(str(img), caption=img.stem.replace("_", " ").title(), use_column_width=True)
    else:
        st.info(
            "No screenshots yet. Screenshots are auto-captured during a live attack run. "
            "You can also add manual screenshots to dashboard/assets/evidence/."
        )
