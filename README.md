# SOC Investigation Simulation

**End-to-End SOC Investigation Simulation** — A fully automated attack chain from port scan to
data exfiltration, with complete SIEM integration, 9 custom Sigma detection rules, and
automated incident reporting.

One command runs the entire simulation: `python run.py`

---

## What This Demonstrates

| Skill Domain | Tools & Techniques |
|-------------|-------------------|
| **Red Team / Offensive** | Nmap (reconnaissance), Metasploit (exploitation, post-exploitation), vsftpd CVE-2011-2523, GTFOBins privilege escalation, DNS tunneling, HTTP exfiltration |
| **Blue Team / Detection** | Suricata IDS, Zeek NSM, ELK SIEM (Elasticsearch + Logstash + Kibana), 9 Sigma detection rules, Splunk SPL translations |
| **Forensics & Response** | Wireshark/tshark PCAP capture, IOC extraction, threat intel enrichment (VirusTotal, AbuseIPDB), chain-of-custody evidence packaging |
| **Threat Intelligence** | MITRE ATT&CK framework mapping, ATT&CK Navigator layer generation, STIX 2.1 bundle export |
| **Reporting** | Automated PDF reports (executive + technical), vis.js interactive timeline, Streamlit live dashboard |
| **Engineering** | Docker Compose lab isolation, Python orchestration, Jinja2 templating, Jupyter threat hunting |

---

## Quick Start

```bash
# 1. Clone and configure
git clone <repo>
cd soc-investigation-sim
cp .env.example .env          # Edit .env with your settings

# 2. Start the Docker lab (Kali + vulnerable target + ELK + Suricata/Zeek)
docker compose up -d

# 3. Run the full simulation
python run.py                  # Runs attack → detection → timeline → reports → dashboard

# 4. View results
# Kibana:     http://localhost:5601
# Dashboard:  http://localhost:8501  (auto-opened)
# Timeline:   reporting/output/timeline.html
# Reports:    reporting/output/executive_summary.pdf
```

**Requirements:** Docker Desktop, Python 3.11+, `pip install -r requirements.txt`

---

## Architecture

```
attack_net (172.20.0.0/24)
  ├── Attacker (172.20.0.5)  — Kali: Nmap, Metasploit, Python orchestration
  ├── Target  (172.20.0.10)  — Ubuntu: vsftpd 2.3.4, Apache 2.4.49, weak SSH
  └── IDS     (172.20.0.254) — Suricata + Zeek (passive sniff → monitoring_net)

monitoring_net (172.21.0.0/24)
  └── SIEM (172.21.0.10) — Elasticsearch + Logstash + Kibana
```

See [docs/architecture.md](docs/architecture.md) for the full network diagram.

---

## Attack Chain (Kill Phases)

```
Recon → Initial Access → Execution → Privilege Escalation → Lateral Movement → Persistence → Exfiltration
 │              │              │               │                    │               │              │
Nmap        vsftpd          Shell           SUID             SSH creds           Cron        DNS tunnel
T1046       CVE-2011-2523   T1059          python3          T1021.004          backdoor     T1048.003
                                           T1548.001                           T1053.003
```

---

## Detection Rules (Sigma)

9 custom Sigma rules cover the full kill chain. Each rule is translated to both
ELK KQL and Splunk SPL (`detection/rules/splunk_spl/`).

| Rule | Technique | Severity |
|------|-----------|----------|
| Network Port Scan | T1046 | Medium |
| vsftpd Backdoor (Port 6200) | T1190 | Critical |
| Shell from Non-Interactive Parent | T1059 | High |
| SUID Binary Abuse (GTFOBins) | T1548.001 | Critical |
| New Cron Job (Remote Beacon) | T1053.003 | High |
| DNS Tunneling | T1048.003 | High |
| HTTP POST Exfiltration | T1041 | Medium |
| SSH Authorized Keys Modified | T1098.004 | High |
| SSH Credential Reuse | T1078 | High |

---

## Outputs

Every run generates:

| Artifact | Description |
|----------|-------------|
| `reporting/output/timeline.html` | Interactive vis.js timeline — click events for evidence |
| `reporting/output/executive_summary.pdf` | 1-page non-technical incident summary |
| `reporting/output/technical_report.pdf` | Full SOC technical report |
| `reporting/output/mitre_layer.json` | ATT&CK Navigator heatmap layer |
| `reporting/output/iocs.stix.json` | STIX 2.1 threat intelligence bundle |
| `reporting/output/ioc_report.json` | Extracted IOCs with threat intel enrichment |
| `reporting/output/evidence_*.zip` | All artifacts + SHA-256 chain of custody |
| `detection/capture/evidence/*.pcap` | Raw packet capture (open in Wireshark) |

---

## Project Structure

```
soc-investigation-sim/
├── run.py                    # Single-command demo runner
├── docker-compose.yml        # 4-container isolated lab
├── attack/                   # Red team: Nmap, Metasploit, post-exploitation
├── detection/                # Blue team: Sigma rules, PCAP analysis, IOC extraction
├── timeline/                 # Incident timeline engine
├── reporting/                # PDF reports, MITRE mapper, STIX exporter
├── dashboard/                # Streamlit live demo dashboard
├── lab/                      # Docker build contexts (attacker, target, SIEM, IDS)
├── notebooks/                # Jupyter threat hunting notebook
└── docs/                     # Architecture, playbooks, recruiter guide
```

---

## Documentation

- [Architecture](docs/architecture.md) — Network topology and data flows
- [MITRE Coverage](docs/mitre-coverage.md) — Full ATT&CK technique mapping
- [Recruiter Guide](docs/recruiter-guide.md) — What this proves and a 5-minute demo script
- [Attack Playbooks](docs/attack-playbooks/) — Phase-by-phase TTP documentation
- [Threat Hunting Notebook](notebooks/threat_hunting.ipynb) — Guided investigation walkthrough
