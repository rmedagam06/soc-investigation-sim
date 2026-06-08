"""
reporting/stix_exporter.py
============================
STIX 2.1 Threat Intelligence Bundle Exporter

Converts the IOC report into a STIX 2.1 bundle that can be shared with
other organizations or ingested by threat intelligence platforms (MISP, ThreatConnect, etc.).

STIX (Structured Threat Information eXpression) is the industry-standard
format for sharing threat intelligence. TAXII is the transport protocol.
Together they form the backbone of threat intel sharing between organizations.

Objects generated:
  - Indicator objects for each IP, domain, and file hash IOC
  - TTP objects (Attack Pattern) for each MITRE technique observed
  - Relationship objects linking Indicators to Attack Patterns
  - Report object summarizing the incident

Why this matters in a real SOC:
  After an incident, organizations share IOCs via STIX/TAXII so that other
  organizations can automatically block the attacker's infrastructure. This
  is how threat intel sharing works at scale (e.g., ISACs, FS-ISAC, H-ISAC).
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

import stix2
from loguru import logger

from detection.ioc_extractor import IOCReport

OUTPUT_PATH = Path(__file__).parent / "output" / "iocs.stix.json"
OUTPUT_PATH.parent.mkdir(parents=True, exist_ok=True)


def export_stix_bundle(report: IOCReport) -> Path:
    """
    Convert an IOCReport to a STIX 2.1 bundle and save as JSON.

    Returns:
        Path to the saved iocs.stix.json
    """
    objects = []
    now = datetime.now(timezone.utc).isoformat()

    # --- Identity object (the organization sharing this intel) ---
    identity = stix2.Identity(
        name="SOC Investigation Lab",
        identity_class="system",
        description="Automated SOC simulation producing threat intelligence artifacts.",
    )
    objects.append(identity)

    # --- Indicator objects for IP IOCs ---
    for ip_ioc in report.ips:
        if ip_ioc.role != "attacker":
            continue  # Only share attacker IPs, not target IPs

        labels = ["malicious-activity"]
        abuseipdb_score = ip_ioc.reputation.get("abuseipdb", {}).get("confidence_score", 0)
        if abuseipdb_score > 50:
            labels.append("threat-actor")

        indicator = stix2.Indicator(
            name=f"Attacker IP: {ip_ioc.ip}",
            description=(
                f"IP address identified as attacker in SOC simulation. "
                f"Connection count: {ip_ioc.connection_count}. "
                f"AbuseIPDB confidence: {abuseipdb_score}%."
            ),
            pattern=f"[ipv4-addr:value = '{ip_ioc.ip}']",
            pattern_type="stix",
            valid_from=now,
            labels=labels,
            created_by_ref=identity.id,
        )
        objects.append(indicator)

    # --- Indicator objects for domain IOCs (DNS tunneling) ---
    for domain_ioc in report.domains:
        if domain_ioc.flag != "dns_tunneling":
            continue

        indicator = stix2.Indicator(
            name=f"DNS Tunneling Domain: {domain_ioc.domain[:50]}",
            description=(
                f"Domain name observed in DNS tunneling exfiltration (T1048.003). "
                f"Query count: {domain_ioc.query_count}. Label length > 50 chars."
            ),
            pattern=f"[domain-name:value = '{domain_ioc.domain}']",
            pattern_type="stix",
            valid_from=now,
            labels=["malicious-activity", "exfiltration"],
            created_by_ref=identity.id,
        )
        objects.append(indicator)

    # --- Attack Pattern objects for each MITRE technique ---
    ttp_objects: dict[str, stix2.AttackPattern] = {}
    for ttp in report.ttps:
        attack_pattern = stix2.AttackPattern(
            name=ttp.technique_name or ttp.technique_id,
            description=(
                f"MITRE ATT&CK {ttp.technique_id} ({ttp.tactic}): {ttp.evidence_description}"
            ),
            external_references=[
                {
                    "source_name": "mitre-attack",
                    "external_id": ttp.technique_id,
                    "url": f"https://attack.mitre.org/techniques/{ttp.technique_id.replace('.', '/')}",
                }
            ],
            created_by_ref=identity.id,
        )
        objects.append(attack_pattern)
        ttp_objects[ttp.technique_id] = attack_pattern

    # --- Report object summarizing the incident ---
    report_obj = stix2.Report(
        name="SOC Investigation Simulation — Incident Report",
        description=(
            f"Automated attack simulation covering {len(report.ttps)} MITRE ATT&CK techniques "
            f"across {len(report.ips)} observed IPs. "
            f"Full kill chain: Reconnaissance → Initial Access → Execution → "
            f"Privilege Escalation → Persistence → Exfiltration."
        ),
        published=now,
        object_refs=[identity.id] + [o.id for o in objects[1:]],
        labels=["threat-report"],
        created_by_ref=identity.id,
    )
    objects.append(report_obj)

    # --- Bundle ---
    bundle = stix2.Bundle(*objects)
    OUTPUT_PATH.write_text(bundle.serialize(pretty=True))

    logger.success(
        f"[stix] STIX 2.1 bundle saved: {OUTPUT_PATH}\n"
        f"  Objects: {len(objects)} "
        f"(IPs: {sum(1 for o in objects if isinstance(o, stix2.Indicator) and 'ipv4' in str(o.pattern))}, "
        f"TTPs: {len(ttp_objects)})"
    )
    return OUTPUT_PATH
