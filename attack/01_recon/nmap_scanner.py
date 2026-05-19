"""
attack/01_recon/nmap_scanner.py
================================
Nmap Reconnaissance Orchestrator

Executes a three-stage Nmap scan against the target and produces a
structured ReconResult dataclass consumed by the exploit selector in
Phase 5. Every scan stage is decorated with its corresponding
MITRE ATT&CK technique.

Scan stages:
  1. Host discovery (-sn): confirm the target is alive before scanning.
  2. Port + version scan (-sS -sV -O): identify open ports, service versions,
     and OS fingerprint. These are the primary inputs for exploit selection.
  3. Script scan (--script vuln,default): run Nmap's NSE scripts to surface
     known vulnerability indicators (e.g., CVE banners, anonymous FTP).

Why structured output matters:
  The raw Nmap XML is preserved for evidence, but the parsed ReconResult
  is a Python dataclass that downstream modules (service_enumerator.py,
  vuln_mapper.py, exploit_selector.py) can consume without re-parsing XML.
  This mirrors how real-world red team tooling works — a shared structured
  data model decouples recon from exploitation.
"""

from __future__ import annotations

import json
import os
import time
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

import nmap
from loguru import logger

from attack.mitre_tagger import mitre, AttackEventLog

# Output directory for raw XML and parsed JSON artifacts
REPORTS_DIR = Path(__file__).parent / "reports"
REPORTS_DIR.mkdir(parents=True, exist_ok=True)


@dataclass
class PortInfo:
    """Represents a single open port on the target."""
    port: int
    protocol: str        # tcp / udp
    state: str           # open / filtered / closed
    service: str         # e.g. "ftp", "ssh", "http"
    version: str         # e.g. "vsftpd 2.3.4"
    banner: str = ""     # Raw banner grabbed by service_enumerator
    cpe: str = ""        # Common Platform Enumeration string (for CVE matching)


@dataclass
class ReconResult:
    """
    Full reconnaissance result for a single target host.
    Passed to vuln_mapper.py and exploit_selector.py.
    """
    host: str
    hostname: str
    is_alive: bool
    os_guess: str
    os_confidence: int              # Nmap's OS detection confidence (0-100)
    open_ports: list[PortInfo] = field(default_factory=list)
    nse_output: dict = field(default_factory=dict)   # Raw NSE script results
    scan_timestamp: str = ""
    scan_duration_s: float = 0.0

    def to_json(self) -> str:
        return json.dumps(asdict(self), indent=2)

    @property
    def tcp_ports(self) -> list[PortInfo]:
        return [p for p in self.open_ports if p.protocol == "tcp"]

    @property
    def exploitable_services(self) -> list[PortInfo]:
        """Returns ports running services with known CVEs (set by vuln_mapper)."""
        return [p for p in self.open_ports if p.cpe]


class NmapScanner:
    """
    Three-stage Nmap orchestrator.

    Wraps python-nmap (which shells out to the nmap binary) and
    normalizes the output into ReconResult dataclasses.
    """

    def __init__(self, target: str):
        self.target = target
        self.nm = nmap.PortScanner()

    @mitre("T1595", "Reconnaissance", "Active Scanning", phase="recon")
    def host_discovery(self) -> bool:
        """
        Stage 1: Ping scan to confirm target liveness before committing to
        a full port scan. Avoids generating noisy traffic if the target is
        offline. ATT&CK T1595 — Active Scanning.
        """
        logger.info(f"[recon] Host discovery: {self.target}")
        self.nm.scan(hosts=self.target, arguments="-sn")
        is_alive = self.target in self.nm.all_hosts()
        logger.info(f"[recon] Target {self.target} {'is alive' if is_alive else 'is down'}")
        return is_alive

    @mitre("T1046", "Discovery", "Network Service Discovery", phase="recon")
    def port_version_scan(self) -> dict:
        """
        Stage 2: SYN scan + version detection + OS fingerprinting.
        -sS: TCP SYN scan (stealth — only sends SYN, no full handshake)
        -sV: version detection (reads banners to identify service versions)
        -O:  OS fingerprinting (TTL + TCP window analysis)
        -p-: scan all 65535 ports
        ATT&CK T1046 — Network Service Discovery.
        """
        logger.info(f"[recon] Port/version scan: {self.target}")
        # --script vuln is included here for combined efficiency.
        # In a real engagement you might run it as a separate stage.
        self.nm.scan(
            hosts=self.target,
            arguments="-sS -sV -O -p- --script vuln,default --open -T4"
        )
        return dict(self.nm[self.target]) if self.target in self.nm.all_hosts() else {}

    @mitre("T1592", "Reconnaissance", "Gather Victim Host Information", phase="recon")
    def run(self) -> Optional[ReconResult]:
        """
        Full scan pipeline: discovery → port scan → parse.
        Returns a ReconResult or None if the target is unreachable.
        """
        start = time.monotonic()

        if not self.host_discovery():
            logger.warning(f"[recon] Target {self.target} unreachable. Aborting.")
            return None

        raw = self.port_version_scan()
        elapsed = round(time.monotonic() - start, 2)

        result = self._parse(raw, elapsed)
        self._save_artifacts(result, raw)
        return result

    def _parse(self, raw: dict, elapsed: float) -> ReconResult:
        """Convert python-nmap dict output to a ReconResult dataclass."""
        host_data = raw or {}

        # OS detection
        os_guess = "Unknown"
        os_confidence = 0
        if "osmatch" in host_data and host_data["osmatch"]:
            best = host_data["osmatch"][0]
            os_guess = best.get("name", "Unknown")
            os_confidence = int(best.get("accuracy", 0))

        # Hostname
        hostname = ""
        if "hostnames" in host_data and host_data["hostnames"]:
            hostname = host_data["hostnames"][0].get("name", "")

        # Open ports
        ports: list[PortInfo] = []
        for proto in ("tcp", "udp"):
            if proto not in host_data:
                continue
            for port_num, port_data in host_data[proto].items():
                if port_data.get("state") != "open":
                    continue
                ports.append(PortInfo(
                    port=int(port_num),
                    protocol=proto,
                    state="open",
                    service=port_data.get("name", ""),
                    version=f"{port_data.get('product', '')} {port_data.get('version', '')}".strip(),
                    cpe=port_data.get("cpe", ""),
                ))

        # NSE script output (keyed by port number for easy lookup)
        nse_output = {}
        if "tcp" in host_data:
            for port_num, port_data in host_data["tcp"].items():
                if port_data.get("script"):
                    nse_output[str(port_num)] = port_data["script"]

        return ReconResult(
            host=self.target,
            hostname=hostname,
            is_alive=True,
            os_guess=os_guess,
            os_confidence=os_confidence,
            open_ports=ports,
            nse_output=nse_output,
            scan_timestamp=datetime.now(timezone.utc).isoformat(),
            scan_duration_s=elapsed,
        )

    def _save_artifacts(self, result: ReconResult, raw: dict) -> None:
        """Persist raw XML and parsed JSON to reports/ for evidence."""
        ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")

        # Parsed JSON
        json_path = REPORTS_DIR / f"recon_{ts}.json"
        json_path.write_text(result.to_json())
        logger.info(f"[recon] Parsed result saved: {json_path}")

        # Raw XML (Nmap produces this automatically via python-nmap)
        xml_path = REPORTS_DIR / f"recon_{ts}.xml"
        xml_path.write_text(self.nm.get_nmap_last_output())
        logger.info(f"[recon] Raw XML saved: {xml_path}")

        # Log open ports summary to console for recruiter demos
        logger.success(
            f"[recon] Found {len(result.open_ports)} open ports on {self.target} "
            f"| OS: {result.os_guess} ({result.os_confidence}% confidence)"
        )
        for p in result.open_ports:
            logger.info(f"  {p.port}/{p.protocol}  {p.service}  {p.version}")
