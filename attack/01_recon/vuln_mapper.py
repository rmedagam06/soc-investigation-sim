"""
attack/01_recon/vuln_mapper.py
================================
Service-to-CVE Vulnerability Mapper

Takes a ReconResult (populated by nmap_scanner + service_enumerator) and
maps each discovered service+version to known CVEs and their corresponding
Metasploit modules.

The local CVE database (VULN_DB below) covers the vulnerabilities present in
the target container. In a real engagement, you would query the NVD API or
Shodan's CVE feed, but a local database keeps this lab self-contained and
reproducible without network access.

Output: VulnMapResult — a ranked list of exploitable targets, sorted by
confidence score, which exploit_selector.py uses to pick the best module.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Optional

from loguru import logger

from attack.mitre_tagger import mitre
from attack.01_recon.nmap_scanner import ReconResult, PortInfo


# ============================================================
# Local CVE / Metasploit module database
# Keys: regex matched against service version string or CPE.
# This covers every vulnerability installed in the target container.
# ============================================================
VULN_DB: list[dict] = [
    {
        "pattern":     r"vsftpd 2\.3\.4",
        "cve":         "CVE-2011-2523",
        "description": "vsftpd 2.3.4 backdoor — sending username containing ':)' opens root shell on port 6200",
        "msf_module":  "exploit/unix/ftp/vsftpd_234_backdoor",
        "payload":     "cmd/unix/interact",
        "confidence":  99,    # Extremely reliable — deterministic backdoor
        "severity":    "critical",
        "cvss":        10.0,
    },
    {
        "pattern":     r"Apache[/ ]2\.4\.49",
        "cve":         "CVE-2021-41773",
        "description": "Apache 2.4.49 path traversal + RCE via mod_cgi (requires Require all granted)",
        "msf_module":  "exploit/multi/http/apache_normalize_path_rce",
        "payload":     "linux/x64/shell_reverse_tcp",
        "confidence":  85,
        "severity":    "critical",
        "cvss":        9.8,
    },
    {
        "pattern":     r"OpenSSH_[56]\.",
        "cve":         "N/A — weak credentials",
        "description": "SSH accessible with default credentials (victim:password123)",
        "msf_module":  "auxiliary/scanner/ssh/ssh_login",
        "payload":     None,
        "confidence":  70,    # Depends on cred list quality
        "severity":    "high",
        "cvss":        7.5,
    },
    {
        "pattern":     r"Samba",
        "cve":         "CVE-2017-7494",
        "description": "SambaCry — writable share + shared library upload → RCE (EternalBlue analog for Linux)",
        "msf_module":  "exploit/linux/samba/is_known_pipename",
        "payload":     "linux/x86/shell_reverse_tcp",
        "confidence":  60,
        "severity":    "critical",
        "cvss":        9.8,
    },
]


@dataclass
class VulnMatch:
    """A single matched vulnerability for a specific port."""
    port: int
    protocol: str
    service: str
    version: str
    cve: str
    description: str
    msf_module: str
    payload: Optional[str]
    confidence: int
    severity: str
    cvss: float


@dataclass
class VulnMapResult:
    """
    Full vulnerability assessment for a target host.
    Passed directly to exploit_selector.py.
    """
    host: str
    matches: list[VulnMatch] = field(default_factory=list)

    @property
    def best_match(self) -> Optional[VulnMatch]:
        """Returns the highest-confidence vulnerability, or None."""
        return max(self.matches, key=lambda m: m.confidence, default=None)

    @property
    def critical_matches(self) -> list[VulnMatch]:
        return [m for m in self.matches if m.severity == "critical"]

    def summary(self) -> str:
        lines = [f"Vulnerability map for {self.host} ({len(self.matches)} matches):"]
        for m in sorted(self.matches, key=lambda x: x.confidence, reverse=True):
            lines.append(
                f"  [{m.confidence}% / CVSS {m.cvss}] {m.cve} on port {m.port} "
                f"— {m.msf_module}"
            )
        return "\n".join(lines)


class VulnMapper:
    """
    Matches ReconResult open ports against the local VULN_DB to produce
    a ranked VulnMapResult.
    """

    def __init__(self, recon: ReconResult):
        self.recon = recon

    @mitre("T1590", "Reconnaissance", "Gather Victim Network Information", phase="recon")
    def map(self) -> VulnMapResult:
        """
        Iterate over open ports and test each against every VULN_DB entry.
        Returns a VulnMapResult sorted by confidence descending.
        """
        result = VulnMapResult(host=self.recon.host)

        for port_info in self.recon.open_ports:
            match = self._match_port(port_info)
            if match:
                result.matches.append(match)

        # Sort by confidence descending so exploit_selector picks the best first.
        result.matches.sort(key=lambda m: m.confidence, reverse=True)

        if result.matches:
            logger.success(f"[vuln_mapper] {len(result.matches)} vulnerabilities found:")
            for m in result.matches:
                logger.warning(f"  {m.cve} (confidence {m.confidence}%) → {m.msf_module}")
        else:
            logger.info("[vuln_mapper] No known vulnerabilities matched.")

        return result

    def _match_port(self, port_info: PortInfo) -> Optional[VulnMatch]:
        """Test a single port's version string against all VULN_DB entries."""
        probe = f"{port_info.service} {port_info.version} {port_info.banner}".strip()

        for entry in VULN_DB:
            if re.search(entry["pattern"], probe, re.IGNORECASE):
                return VulnMatch(
                    port=port_info.port,
                    protocol=port_info.protocol,
                    service=port_info.service,
                    version=port_info.version,
                    cve=entry["cve"],
                    description=entry["description"],
                    msf_module=entry["msf_module"],
                    payload=entry["payload"],
                    confidence=entry["confidence"],
                    severity=entry["severity"],
                    cvss=entry["cvss"],
                )
        return None
