# Lab Architecture

## Network Topology

```
┌─────────────────────────────────────────────────────────────────────┐
│                         attack_net (172.20.0.0/24)                  │
│                                                                      │
│  ┌─────────────────┐      ┌─────────────────┐                       │
│  │   ATTACKER      │      │    TARGET        │                       │
│  │  172.20.0.5     │──────│  172.20.0.10     │                       │
│  │  Kali Linux     │      │  Ubuntu 22.04    │                       │
│  │  Nmap           │      │  vsftpd 2.3.4    │                       │
│  │  Metasploit     │      │  Apache 2.4.49   │                       │
│  │  pymetasploit3  │      │  OpenSSH (weak)  │                       │
│  └─────────────────┘      └────────┬─────────┘                       │
│                                    │ Filebeat ships logs              │
│          ┌─────────────────────────┴──────────────────────────────┐  │
│          │                   IDS 172.20.0.254                      │  │
│          │    Suricata (signature IDS) + Zeek (network monitor)    │  │
│          └─────────────────────────┬──────────────────────────────┘  │
└────────────────────────────────────┼───────────────────────────────── ┘
                                     │ monitoring_net (172.21.0.0/24)
                          ┌──────────┴──────────┐
                          │    SIEM 172.21.0.10  │
                          │  Elasticsearch 8.x   │
                          │  Logstash            │
                          │  Kibana :5601        │
                          └─────────────────────┘
```

## Component Roles

| Component | IP | Role |
|-----------|-----|------|
| Attacker  | 172.20.0.5  | Runs Nmap + Metasploit attack chain |
| Target    | 172.20.0.10 | Intentionally vulnerable Ubuntu server |
| IDS       | 172.20.0.254 | Passive traffic monitoring (Suricata + Zeek) |
| SIEM      | 172.21.0.10 | Log aggregation and dashboards (ELK) |

## Data Flows

```
Target host logs ──► Filebeat ──► Logstash :5044 ──► Elasticsearch
Attack traffic   ──► Suricata ──► EVE JSON ──► Logstash :5045 ──► Elasticsearch
Attack traffic   ──► Zeek ──► Structured logs ──► Logstash :5046 ──► Elasticsearch
Metasploit events ─► NDJSON file ──► Logstash :5047 ──► Elasticsearch
PCAP capture     ──► tshark ──► .pcap file ──► pcap_analyzer.py ──► IOC report
```

## Port Map

| Port | Host Mapping | Service |
|------|-------------|---------|
| 5601 | localhost:5601 | Kibana UI |
| 9200 | localhost:9200 | Elasticsearch API |
| 8501 | localhost:8501 | Streamlit dashboard |
| 2221 | localhost:2221 | Target SSH (mapped from 22) |
| 8080 | localhost:8080 | Target Apache |
| 2121 | localhost:2121 | Target FTP vsftpd |
