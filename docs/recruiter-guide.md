# Recruiter Guide — SOC Investigation Simulation

## What This Project Is

This project is a fully automated, end-to-end cybersecurity simulation that
demonstrates both **offensive security** (red team) and **defensive security**
(blue team / SOC analyst) skills in a single codebase.

A simulated attacker runs an automated attack chain against a vulnerable server.
The defensive layer detects the attack, and the system automatically produces a
structured incident report — the same deliverable a real SOC team produces after
an incident.

---

## Skills Demonstrated

| Tool / Concept | Where Used | What It Proves |
|---------------|-----------|----------------|
| **Nmap** | `attack/01_recon/nmap_scanner.py` | Network reconnaissance and service fingerprinting |
| **Metasploit** | `attack/02_exploitation/msf_client.py` | Exploit automation and session management |
| **Wireshark/tshark** | `detection/capture/pcap_capturer.py` | Packet capture and forensic analysis |
| **Suricata IDS** | `lab/ids/suricata.yaml` | Signature-based intrusion detection |
| **Zeek NSM** | `lab/ids/zeek-local.zeek` | Network security monitoring and semantic logging |
| **ELK Stack** | `lab/siem/logstash/pipelines/` | SIEM log ingestion, parsing, and dashboards |
| **Sigma Rules** | `detection/rules/sigma/` | Detection engineering (9 rules covering full kill chain) |
| **MITRE ATT&CK** | `attack/mitre_tagger.py` | Threat modeling and technique mapping |
| **Python** | All `attack/`, `detection/`, `timeline/` | Automation and tooling development |
| **Docker** | `docker-compose.yml` | Infrastructure as code, lab isolation |
| **STIX 2.1** | `reporting/stix_exporter.py` | Threat intelligence sharing standards |
| **Jinja2 / PDF** | `reporting/report_generator.py` | Automated incident reporting |
| **Streamlit** | `dashboard/` | Security dashboard development |
| **Jupyter** | `notebooks/threat_hunting.ipynb` | Threat hunting methodology |

---

## 5-Minute Live Demo Script

1. **Show the Docker lab:** `docker compose ps` — four containers, all healthy.

2. **Run the attack:** `python run.py` — watch the progress bar execute Nmap scan,
   Metasploit exploit, privilege escalation, persistence, and exfiltration.

3. **Open Kibana** (http://localhost:5601) — show the **Attack Reconstruction** dashboard
   with the attacker's IP, port scan alerts, and the vsftpd backdoor alert.

4. **Open the timeline** (`reporting/output/timeline.html`) — click on any event
   to see the raw evidence popup linking the attacker action to SIEM evidence.

5. **Show the MITRE layer** — import `reporting/output/mitre_layer.json` into
   the ATT&CK Navigator to show the red/green coverage heatmap.

6. **Show the PDF report** (`reporting/output/technical_report.pdf`) — walk through
   the IOC table and remediation checklist.

7. **Show the Sigma rules** (`detection/rules/sigma/`) — explain that these are
   the same format used by real SOC teams in Splunk, ELK, and Microsoft Sentinel.

---

## Key Concepts Explained Simply

**Kill Chain:** A framework that breaks an attack into phases (Recon → Exploit →
Persist → Exfil). The kill chain view lets defenders see where they stopped the
attack — or didn't.

**SIEM:** Security Information and Event Management. A system that aggregates
logs from all your systems so you can search them, set alerts, and investigate
incidents in one place. Think of it as Google for your security logs.

**Sigma:** A standard language for writing detection rules that work across
different SIEM platforms (Splunk, ELK, Microsoft Sentinel). Writing Sigma rules
means your detections are portable — they're not locked to one vendor.

**MITRE ATT&CK:** A publicly available database of attack techniques used by
real-world threat actors. Security teams use it to ensure their defenses cover
the methods attackers actually use.

**STIX 2.1:** A standard format for sharing threat intelligence (attack indicators)
between organizations. Like a universal language for "here's what to watch for."

---

## What Makes This Portfolio-Grade

1. **Full kill chain:** The project covers all 7 major attack phases, not just exploitation.

2. **Ground truth + detection:** The Metasploit event log gives us exact timestamps for
   every attacker action. We can measure exactly how quickly Suricata/Zeek detected each
   technique — a key SOC engineering metric called "time-to-detect."

3. **Standards-based outputs:** STIX 2.1, Sigma, MITRE ATT&CK Navigator — the actual
   formats used in the industry.

4. **Chain of custody:** The evidence locker with SHA-256 hashes demonstrates forensic
   best practices used in real incident response.

5. **Fully automated:** One command (`python run.py`) runs the entire simulation end-to-end.
   This shows engineering maturity — the ability to build reliable, reproducible systems.
