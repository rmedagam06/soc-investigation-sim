# Attack Playbook: Reconnaissance

## Phase Overview

Reconnaissance is the first phase of the kill chain. The attacker collects
information about the target without yet interacting in an obviously malicious way.

---

## Technique: T1595 — Active Scanning

**What the attacker does:**
Sends probes to the target IP to discover which hosts are alive. In this lab,
this is the Nmap `-sn` (ping scan) phase.

**Command:** `nmap -sn 172.20.0.10`

**Evidence left behind:**
- ICMP echo request/reply in PCAP (if ICMP allowed)
- Failed TCP connections to port 80/443 in Zeek conn.log
- Suricata may fire ET SCAN rules on high-frequency ICMP

**Sigma rule:** T1046_network_scan.yml (covers both T1595 and T1046)

---

## Technique: T1046 — Network Service Discovery

**What the attacker does:**
Scans all 65,535 ports to identify which services are running. Uses TCP SYN
scan (-sS) which doesn't complete the handshake — stealthier than a full connect scan.

**Command:** `nmap -sS -sV -O -p- 172.20.0.10`

**Evidence left behind:**
- Thousands of S0 (SYN sent, no response) and REJ (RST received) entries in Zeek conn.log
- Open port entries (SF = successful handshake) for ports 21, 22, 80
- Suricata ET SCAN rules fire on port scan patterns
- The scan takes 2-5 minutes on a full 65535-port scan — visible as a sustained spike

**Key finding from scan:**
```
PORT   STATE  SERVICE  VERSION
21/tcp open   ftp      vsftpd 2.3.4
22/tcp open   ssh      OpenSSH 8.9
80/tcp open   http     Apache httpd 2.4.49
```

**Sigma rule:** T1046_network_scan.yml

---

## Technique: T1592.002 — Gather Victim Software Information

**What the attacker does:**
Banner-grabs each open port to identify the exact service version. The FTP banner
reveals "220 (vsFTPd 2.3.4)" — immediately matching CVE-2011-2523.

**Command:** `nc -v 172.20.0.10 21` → reads "220 (vsFTPd 2.3.4)"

**Evidence left behind:**
- TCP connection to port 21 in Zeek conn.log (state SF)
- FTP CONNECT in vsftpd.log on target

**Outcome:** Version string confirms exploitation candidate. vuln_mapper.py maps
this to CVE-2011-2523 with 99% confidence.
