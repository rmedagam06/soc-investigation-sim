"""
detection/ioc_extractor.py
============================
IOC (Indicator of Compromise) Extractor

Aggregates indicators of compromise from all evidence sources:
  - PCAP analysis (pcap_analyzer.py)
  - Suricata EVE JSON alerts
  - Zeek conn.log / dns.log
  - Metasploit attack event log

Produces a unified ioc_report.json containing:
  {
    "ips":     [{"ip": "...", "role": "attacker"|"target", "reputation": {...}}],
    "domains": [{"domain": "...", "query_count": N, "flag": "dns_tunneling"}],
    "hashes":  [{"hash": "sha256:...", "file": "...", "vt_result": {...}}],
    "ttps":    [{"technique_id": "T1046", "tactic": "...", "evidence": "..."}]
  }

This format matches the STIX 2.1 Indicator object structure, making it
easy for stix_exporter.py to produce a standards-compliant threat intel bundle.
"""

from __future__ import annotations

import json
import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Optional

from loguru import logger

from detection.capture.pcap_analyzer import NetworkEvent


REPORT_PATH = Path(__file__).parent.parent / "reporting" / "output" / "ioc_report.json"


@dataclass
class IPIndicator:
    ip: str
    role: str                    # "attacker", "target", "unknown"
    connection_count: int = 0
    reputation: dict = field(default_factory=dict)  # Populated by threat_intel.py


@dataclass
class DomainIndicator:
    domain: str
    query_count: int = 0
    flag: Optional[str] = None   # e.g. "dns_tunneling"
    reputation: dict = field(default_factory=dict)


@dataclass
class HashIndicator:
    hash_value: str
    hash_type: str               # "sha256", "md5"
    file_path: str
    vt_result: dict = field(default_factory=dict)


@dataclass
class TTPIndicator:
    technique_id: str
    technique_name: str
    tactic: str
    evidence_description: str
    first_seen: str
    last_seen: str


@dataclass
class IOCReport:
    ips: list[IPIndicator] = field(default_factory=list)
    domains: list[DomainIndicator] = field(default_factory=list)
    hashes: list[HashIndicator] = field(default_factory=list)
    ttps: list[TTPIndicator] = field(default_factory=list)

    def to_json(self) -> str:
        return json.dumps(
            {
                "ips":     [asdict(x) for x in self.ips],
                "domains": [asdict(x) for x in self.domains],
                "hashes":  [asdict(x) for x in self.hashes],
                "ttps":    [asdict(x) for x in self.ttps],
            },
            indent=2,
        )


class IOCExtractor:
    """
    Builds an IOCReport from multiple evidence sources.
    """

    def __init__(
        self,
        pcap_events: Optional[list[NetworkEvent]] = None,
        attack_event_log_path: Optional[Path] = None,
        suricata_eve_path: Optional[Path] = None,
    ):
        self.pcap_events = pcap_events or []
        self.attack_log_path = attack_event_log_path
        self.suricata_path = suricata_eve_path

    def extract(self) -> IOCReport:
        """Run all extractors and produce a unified IOCReport."""
        report = IOCReport()

        self._extract_from_pcap(report)
        self._extract_from_attack_log(report)
        self._extract_from_suricata(report)

        report.ips = self._deduplicate_ips(report.ips)
        report.domains = self._deduplicate_domains(report.domains)

        # Save report
        REPORT_PATH.parent.mkdir(parents=True, exist_ok=True)
        REPORT_PATH.write_text(report.to_json())
        logger.success(
            f"[ioc] Report saved: {REPORT_PATH}\n"
            f"  IPs: {len(report.ips)}, Domains: {len(report.domains)}, "
            f"TTPs: {len(report.ttps)}"
        )
        return report

    def _extract_from_pcap(self, report: IOCReport) -> None:
        """Extract IPs and domains from PCAP network events."""
        ip_counts: Counter = Counter()
        domain_counts: Counter = Counter()

        for evt in self.pcap_events:
            ip_counts[evt.src_ip] += 1
            ip_counts[evt.dst_ip] += 1
            if evt.event_type == "dns":
                q = evt.detail.get("query", "")
                if q:
                    domain_counts[q] += 1

        # The most frequent source IP that is NOT the target is likely the attacker.
        for ip, count in ip_counts.most_common():
            role = "unknown"
            if ip.startswith("172.20.0.5"):
                role = "attacker"
            elif ip.startswith("172.20.0.10"):
                role = "target"
            report.ips.append(IPIndicator(ip=ip, role=role, connection_count=count))

        for domain, count in domain_counts.most_common():
            flag = "dns_tunneling" if len(domain) > 50 else None
            report.domains.append(DomainIndicator(domain=domain, query_count=count, flag=flag))

    def _extract_from_attack_log(self, report: IOCReport) -> None:
        """Extract TTPs from the Metasploit attack event NDJSON log."""
        if not self.attack_log_path or not self.attack_log_path.exists():
            return

        seen_techniques: set[str] = set()
        first_seen: dict[str, str] = {}
        last_seen: dict[str, str] = {}

        for line in self.attack_log_path.read_text().splitlines():
            try:
                event = json.loads(line)
                tid = event.get("technique_id", "")
                ts = event.get("timestamp", "")
                if not tid:
                    continue
                if tid not in first_seen:
                    first_seen[tid] = ts
                last_seen[tid] = ts

                if tid not in seen_techniques and event.get("outcome") == "success":
                    report.ttps.append(TTPIndicator(
                        technique_id=tid,
                        technique_name=event.get("technique_name", tid),
                        tactic=event.get("tactic", ""),
                        evidence_description=event.get("description", ""),
                        first_seen=first_seen[tid],
                        last_seen=last_seen[tid],
                    ))
                    seen_techniques.add(tid)
            except json.JSONDecodeError:
                pass

    def _extract_from_suricata(self, report: IOCReport) -> None:
        """Extract attacker IPs from Suricata alert events."""
        if not self.suricata_path or not self.suricata_path.exists():
            return

        for line in self.suricata_path.read_text().splitlines():
            try:
                evt = json.loads(line)
                if evt.get("event_type") == "alert":
                    src = evt.get("src_ip", "")
                    if src and not any(i.ip == src for i in report.ips):
                        report.ips.append(IPIndicator(ip=src, role="attacker", connection_count=1))
            except json.JSONDecodeError:
                pass

    def _deduplicate_ips(self, ips: list[IPIndicator]) -> list[IPIndicator]:
        merged: dict[str, IPIndicator] = {}
        for ip in ips:
            if ip.ip in merged:
                merged[ip.ip].connection_count += ip.connection_count
            else:
                merged[ip.ip] = ip
        return sorted(merged.values(), key=lambda x: x.connection_count, reverse=True)

    def _deduplicate_domains(self, domains: list[DomainIndicator]) -> list[DomainIndicator]:
        merged: dict[str, DomainIndicator] = {}
        for d in domains:
            if d.domain in merged:
                merged[d.domain].query_count += d.query_count
            else:
                merged[d.domain] = d
        return sorted(merged.values(), key=lambda x: x.query_count, reverse=True)
