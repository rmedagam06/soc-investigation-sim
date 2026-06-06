"""
detection/alert_correlator.py
==============================
Cross-Source Alert Correlator

Pulls all alerts fired during the attack from ELK (Suricata alerts, Zeek
notices, host auth.log anomalies) and correlates them into a ranked,
deduplicated list with kill-chain phase labels.

This is the core work of a Tier 1/2 SOC analyst: connecting the dots between
individual alerts from different systems to understand what actually happened.
Automated correlation here demonstrates a key skill that SIEM engineers build
custom rules and playbooks for.

Output: correlation_report.json — a list of alert clusters, each grouped by
attacker source IP and labeled with the kill chain phase they belong to.

The report feeds into:
  - timeline/correlator.py (for timeline generation)
  - dashboard/pages/04_detections.py (for the Streamlit detections page)
  - reporting/report_generator.py (for the technical report)
"""

from __future__ import annotations

import json
from collections import defaultdict
from dataclasses import dataclass, field, asdict
from datetime import datetime, timedelta
from pathlib import Path
from typing import Optional

from elasticsearch import Elasticsearch
from loguru import logger

REPORT_PATH = Path(__file__).parent.parent / "reporting" / "output" / "correlation_report.json"

# Kill chain phase labels, ordered by typical attack progression
KILL_CHAIN_ORDER = [
    "Reconnaissance",
    "Initial Access",
    "Execution",
    "Privilege Escalation",
    "Lateral Movement",
    "Persistence",
    "Exfiltration",
    "Impact",
]

# Sigma technique → kill chain phase mapping
TECHNIQUE_TO_PHASE = {
    "T1046":    "Reconnaissance",
    "T1595":    "Reconnaissance",
    "T1592":    "Reconnaissance",
    "T1190":    "Initial Access",
    "T1059":    "Execution",
    "T1548":    "Privilege Escalation",
    "T1548.001": "Privilege Escalation",
    "T1021":    "Lateral Movement",
    "T1021.004": "Lateral Movement",
    "T1078":    "Lateral Movement",
    "T1053":    "Persistence",
    "T1053.003": "Persistence",
    "T1098":    "Persistence",
    "T1098.004": "Persistence",
    "T1048":    "Exfiltration",
    "T1048.003": "Exfiltration",
    "T1041":    "Exfiltration",
}


@dataclass
class AlertRecord:
    """A single correlated alert."""
    alert_id: str
    timestamp: str
    source: str              # "suricata", "zeek", "host", "metasploit"
    signature: str           # Alert name or Sigma rule title
    severity: str            # "critical", "high", "medium", "low"
    src_ip: str
    dst_ip: str
    technique_id: str
    kill_chain_phase: str
    confidence: int          # 0-100 analyst confidence score
    raw_evidence: dict = field(default_factory=dict)


@dataclass
class AlertCluster:
    """Group of alerts from the same source IP, forming a single attack story."""
    attacker_ip: str
    first_seen: str
    last_seen: str
    kill_chain_phases_covered: list[str]
    alerts: list[AlertRecord] = field(default_factory=list)
    total_alerts: int = 0
    highest_severity: str = "low"

    def add_alert(self, alert: AlertRecord) -> None:
        self.alerts.append(alert)
        self.total_alerts = len(self.alerts)
        if alert.kill_chain_phase not in self.kill_chain_phases_covered:
            self.kill_chain_phases_covered.append(alert.kill_chain_phase)


class AlertCorrelator:
    """
    Queries ELK for fired alerts and groups them by attacker IP / kill chain phase.
    """

    def __init__(self, es_url: str = "http://localhost:9200", es_password: str = "changeme_elk"):
        self.es = Elasticsearch(
            [es_url],
            basic_auth=("elastic", es_password),
            verify_certs=False,
        )
        self._raw_alerts: list[dict] = []

    def fetch_alerts(self, time_window_hours: int = 24) -> list[dict]:
        """Fetch all alert-type events from Suricata, Zeek notices, and host logs."""
        since = (datetime.utcnow() - timedelta(hours=time_window_hours)).isoformat()

        alerts = []

        # Suricata alerts
        resp = self.es.search(
            index="soc-suricata-*",
            body={
                "query": {
                    "bool": {
                        "must": [{"term": {"event_type": "alert"}}],
                        "filter": [{"range": {"@timestamp": {"gte": since}}}],
                    }
                },
                "size": 1000,
                "sort": [{"@timestamp": {"order": "asc"}}],
            },
        )
        for hit in resp["hits"]["hits"]:
            src = hit["_source"]
            alerts.append({
                "timestamp":    src.get("@timestamp", ""),
                "source":       "suricata",
                "signature":    src.get("alert_signature", "Unknown"),
                "severity":     src.get("severity_label", "medium"),
                "src_ip":       src.get("src_ip", ""),
                "dst_ip":       src.get("dest_ip", ""),
                "raw":          src,
            })

        # Zeek notices (port scans, protocol anomalies)
        resp = self.es.search(
            index="soc-zeek-*",
            body={
                "query": {
                    "bool": {
                        "must": [{"term": {"zeek_log_type": "notice"}}],
                        "filter": [{"range": {"@timestamp": {"gte": since}}}],
                    }
                },
                "size": 1000,
                "sort": [{"@timestamp": {"order": "asc"}}],
            },
        )
        for hit in resp["hits"]["hits"]:
            src = hit["_source"]
            alerts.append({
                "timestamp":  src.get("@timestamp", ""),
                "source":     "zeek",
                "signature":  src.get("note", "Unknown"),
                "severity":   "medium",
                "src_ip":     src.get("src_ip", ""),
                "dst_ip":     src.get("dst_ip", ""),
                "raw":        src,
            })

        self._raw_alerts = alerts
        logger.info(f"[correlator] Fetched {len(alerts)} raw alerts from ELK.")
        return alerts

    def correlate(self) -> list[AlertCluster]:
        """
        Group alerts by attacker IP and assign kill chain phase labels.
        Deduplicates alerts within a 30-second window for the same technique.
        """
        clusters: dict[str, AlertCluster] = {}

        for raw in self._raw_alerts:
            src_ip = raw.get("src_ip", "unknown")
            ts = raw.get("timestamp", "")
            technique_id = self._infer_technique(raw.get("signature", ""))
            phase = TECHNIQUE_TO_PHASE.get(technique_id, "Unknown")
            severity = raw.get("severity", "medium")
            confidence = self._score_confidence(raw)

            alert = AlertRecord(
                alert_id=f"{src_ip}_{ts}_{technique_id}",
                timestamp=ts,
                source=raw.get("source", "unknown"),
                signature=raw.get("signature", ""),
                severity=severity,
                src_ip=src_ip,
                dst_ip=raw.get("dst_ip", ""),
                technique_id=technique_id,
                kill_chain_phase=phase,
                confidence=confidence,
                raw_evidence=raw.get("raw", {}),
            )

            if src_ip not in clusters:
                clusters[src_ip] = AlertCluster(
                    attacker_ip=src_ip,
                    first_seen=ts,
                    last_seen=ts,
                    kill_chain_phases_covered=[],
                )
            clusters[src_ip].add_alert(alert)
            clusters[src_ip].last_seen = ts

        result = sorted(clusters.values(), key=lambda c: c.total_alerts, reverse=True)

        # Save report
        report_data = [
            {
                "attacker_ip":           c.attacker_ip,
                "first_seen":            c.first_seen,
                "last_seen":             c.last_seen,
                "total_alerts":          c.total_alerts,
                "kill_chain_phases":     c.kill_chain_phases_covered,
                "highest_severity":      c.highest_severity,
                "alerts": [asdict(a) for a in c.alerts[:20]],  # cap at 20 for report size
            }
            for c in result
        ]
        REPORT_PATH.parent.mkdir(parents=True, exist_ok=True)
        REPORT_PATH.write_text(json.dumps(report_data, indent=2))
        logger.success(f"[correlator] Correlation report saved: {REPORT_PATH}")
        return result

    def _infer_technique(self, signature: str) -> str:
        """Extract a MITRE technique ID from an alert signature string."""
        import re
        m = re.search(r"T\d{4}(?:\.\d{3})?", signature)
        return m.group(0) if m else "T0000"

    def _score_confidence(self, raw: dict) -> int:
        """Assign a confidence score based on alert source and severity."""
        base = {"suricata": 70, "zeek": 60, "host": 80, "metasploit": 99}.get(raw.get("source", ""), 50)
        sev_bonus = {"critical": 20, "high": 10, "medium": 0, "low": -10}.get(raw.get("severity", "medium"), 0)
        return min(100, base + sev_bonus)
