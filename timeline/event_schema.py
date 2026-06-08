"""
timeline/event_schema.py
=========================
Unified Incident Event Schema

The IncidentEvent dataclass is the canonical data model for the timeline
engine. Every event source (PCAP, SIEM, Metasploit, Suricata, Zeek, host
logs) normalizes its output to this schema before being passed to the
correlator and timeline generator.

Having a unified schema is critical for cross-source correlation:
  - Without normalization, timestamps have different formats
  - Field names differ (src_ip vs source_ip vs SrcIp)
  - Severity scales are inconsistent (1-4 vs low/medium/high)
  - You can't sort or deduplicate across sources

This mirrors what SIEM vendors call a "Common Information Model" (CIM) or
"Elastic Common Schema" (ECS) — industry standards for exactly this problem.

Confidence scoring:
  100 = Ground truth (Metasploit event log — we know what happened)
  80-99 = Host log evidence (auditd, auth.log — very high fidelity)
  60-79 = IDS alert (Suricata) — signature may have FP rate
  40-59 = Network observation (Zeek) — behavioral, not signature-based
  0-39  = Inferred/reconstructed — low confidence
"""

from __future__ import annotations

import json
import uuid
from dataclasses import dataclass, field, asdict
from enum import Enum
from typing import Optional


class EventSource(str, Enum):
    METASPLOIT = "metasploit"    # Attack event log — ground truth
    HOST       = "host"          # auth.log, syslog, auditd
    SURICATA   = "suricata"      # IDS signature alert
    ZEEK       = "zeek"          # Network semantic log
    PCAP       = "pcap"          # Raw packet analysis
    INFERRED   = "inferred"      # Reconstructed from circumstantial evidence


class KillChainPhase(str, Enum):
    RECONNAISSANCE     = "Reconnaissance"
    INITIAL_ACCESS     = "Initial Access"
    EXECUTION          = "Execution"
    PRIVILEGE_ESCALATION = "Privilege Escalation"
    LATERAL_MOVEMENT   = "Lateral Movement"
    PERSISTENCE        = "Persistence"
    EXFILTRATION       = "Exfiltration"
    IMPACT             = "Impact"
    UNKNOWN            = "Unknown"


@dataclass
class IncidentEvent:
    """
    A single timestamped, sourced, normalized event in the incident timeline.
    All upstream modules produce these; the correlator sorts and deduplicates them.
    """
    event_id: str
    timestamp: str               # ISO 8601 UTC
    source: EventSource          # Which system produced this event
    technique_id: str            # MITRE ATT&CK technique, e.g. "T1046"
    tactic: str                  # MITRE tactic name, e.g. "Reconnaissance"
    kill_chain_phase: KillChainPhase
    description: str             # Human-readable event description
    raw_evidence: dict           # The original log line / alert / packet summary
    confidence: int              # 0-100 confidence score
    severity: str                # "critical", "high", "medium", "low", "info"
    src_ip: Optional[str] = None
    dst_ip: Optional[str] = None
    src_port: Optional[int] = None
    dst_port: Optional[int] = None
    target_user: Optional[str] = None
    msf_module: Optional[str] = None
    ioc_flag: Optional[str] = None   # Set if this event produced a forensic IOC

    def to_dict(self) -> dict:
        d = asdict(self)
        d["source"] = self.source.value
        d["kill_chain_phase"] = self.kill_chain_phase.value
        return d

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2)

    @classmethod
    def from_attack_log(cls, raw: dict) -> "IncidentEvent":
        """
        Create an IncidentEvent from a Metasploit attack event NDJSON record.
        These are ground truth — confidence is always 100.
        """
        return cls(
            event_id=raw.get("event_id", str(uuid.uuid4())),
            timestamp=raw.get("timestamp", ""),
            source=EventSource.METASPLOIT,
            technique_id=raw.get("technique_id", "T0000"),
            tactic=raw.get("tactic", ""),
            kill_chain_phase=_phase_from_tactic(raw.get("tactic", "")),
            description=raw.get("description", ""),
            raw_evidence=raw,
            confidence=100,
            severity=_severity_from_phase(raw.get("phase", "")),
            src_ip=raw.get("attacker_ip"),
            dst_ip=raw.get("target_ip"),
            msf_module=raw.get("msf_module"),
        )

    @classmethod
    def from_suricata(cls, raw: dict) -> "IncidentEvent":
        """Create an IncidentEvent from a Suricata EVE JSON alert."""
        sev_map = {"1": "critical", "2": "high", "3": "medium", "4": "low"}
        return cls(
            event_id=str(uuid.uuid4()),
            timestamp=raw.get("@timestamp", ""),
            source=EventSource.SURICATA,
            technique_id=_extract_technique(raw.get("alert_signature", "")),
            tactic="",
            kill_chain_phase=KillChainPhase.UNKNOWN,
            description=raw.get("alert_signature", "Suricata alert"),
            raw_evidence=raw,
            confidence=70,
            severity=sev_map.get(str(raw.get("alert_severity_int", "3")), "medium"),
            src_ip=raw.get("src_ip"),
            dst_ip=raw.get("dest_ip"),
            src_port=raw.get("src_port"),
            dst_port=raw.get("dest_port"),
        )

    @classmethod
    def from_zeek(cls, raw: dict) -> "IncidentEvent":
        """Create an IncidentEvent from a Zeek log record."""
        return cls(
            event_id=str(uuid.uuid4()),
            timestamp=raw.get("@timestamp", ""),
            source=EventSource.ZEEK,
            technique_id="T0000",
            tactic="",
            kill_chain_phase=KillChainPhase.UNKNOWN,
            description=f"Zeek {raw.get('zeek_log_type', 'conn')}: {raw.get('src_ip')} → {raw.get('dst_ip')}:{raw.get('dst_port')}",
            raw_evidence=raw,
            confidence=55,
            severity="info",
            src_ip=raw.get("src_ip"),
            dst_ip=raw.get("dst_ip"),
            src_port=raw.get("src_port"),
            dst_port=raw.get("dst_port"),
        )


def _phase_from_tactic(tactic: str) -> KillChainPhase:
    mapping = {
        "Reconnaissance":        KillChainPhase.RECONNAISSANCE,
        "Initial Access":        KillChainPhase.INITIAL_ACCESS,
        "Execution":             KillChainPhase.EXECUTION,
        "Privilege Escalation":  KillChainPhase.PRIVILEGE_ESCALATION,
        "Lateral Movement":      KillChainPhase.LATERAL_MOVEMENT,
        "Persistence":           KillChainPhase.PERSISTENCE,
        "Exfiltration":          KillChainPhase.EXFILTRATION,
        "Impact":                KillChainPhase.IMPACT,
    }
    return mapping.get(tactic, KillChainPhase.UNKNOWN)


def _severity_from_phase(phase: str) -> str:
    mapping = {
        "recon":             "medium",
        "exploitation":      "critical",
        "post_exploitation": "high",
        "exfiltration":      "high",
    }
    return mapping.get(phase, "medium")


def _extract_technique(signature: str) -> str:
    import re
    m = re.search(r"T\d{4}(?:\.\d{3})?", signature)
    return m.group(0) if m else "T0000"
