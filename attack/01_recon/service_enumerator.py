"""
attack/01_recon/service_enumerator.py
======================================
Banner Grabbing & Version Fingerprinting

After Nmap identifies open ports, this module connects to each service
and reads its banner — the text a server sends immediately on connection.
Banners often reveal exact version strings that Nmap misses with -sV,
especially for custom or patched services.

Key targets in this lab:
  - Port 21 (vsftpd): banner reads "220 (vsFTPd 2.3.4)" — exact CVE match.
  - Port 22 (SSH): banner reads "SSH-2.0-OpenSSH_X.Y" — version for checks.
  - Port 80 (Apache): Server header in HTTP response reveals Apache version.

The output updates the ReconResult.open_ports[*].banner field in-place,
which vuln_mapper.py then uses for CVE matching.
"""

from __future__ import annotations

import socket
import ssl
import re
from typing import Optional

from loguru import logger

from attack.mitre_tagger import mitre
from attack.01_recon.nmap_scanner import ReconResult, PortInfo

# Timeout per banner grab attempt (seconds).
# Short enough not to stall the chain; long enough for slow services.
BANNER_TIMEOUT = 3.0

# Known vulnerable version patterns — used to immediately flag high-value targets.
KNOWN_VULNERABLE = {
    r"vsftpd 2\.3\.4":      ("CVE-2011-2523", "exploit/unix/ftp/vsftpd_234_backdoor"),
    r"Apache/2\.4\.49":     ("CVE-2021-41773", "exploit/multi/http/apache_normalize_path_rce"),
    r"OpenSSH_[456]\.":     ("Weak SSH version", None),
}


class ServiceEnumerator:
    """
    Banner-grabs each open port on the target and annotates ReconResult
    with exact version strings and vulnerability flags.
    """

    def __init__(self, result: ReconResult):
        self.result = result

    @mitre("T1592.002", "Reconnaissance", "Gather Victim Software Information", phase="recon")
    def enumerate_all(self) -> ReconResult:
        """
        Banner-grab every open TCP port and update the ReconResult in-place.
        Returns the same ReconResult with .banner fields populated.
        """
        for port_info in self.result.tcp_ports:
            banner = self._grab_banner(self.result.host, port_info)
            if banner:
                port_info.banner = banner
                self._check_known_vuln(port_info, banner)
        return self.result

    def _grab_banner(self, host: str, port_info: PortInfo) -> Optional[str]:
        """
        Attempt to read a service banner using protocol-appropriate probes.
        Falls back to a raw TCP read if no specific handler exists.
        """
        try:
            if port_info.service in ("ftp",) or port_info.port == 21:
                return self._grab_ftp(host, port_info.port)
            elif port_info.service in ("ssh",) or port_info.port == 22:
                return self._grab_ssh(host, port_info.port)
            elif port_info.service in ("http", "https") or port_info.port in (80, 443, 8080):
                return self._grab_http(host, port_info.port)
            else:
                return self._grab_raw(host, port_info.port)
        except (socket.timeout, ConnectionRefusedError, OSError) as e:
            logger.debug(f"[enum] banner grab failed {host}:{port_info.port} — {e}")
            return None

    def _grab_ftp(self, host: str, port: int) -> str:
        """FTP sends its banner immediately on connect (RFC 959)."""
        with socket.create_connection((host, port), timeout=BANNER_TIMEOUT) as s:
            return s.recv(1024).decode(errors="replace").strip()

    def _grab_ssh(self, host: str, port: int) -> str:
        """SSH sends a version string before key exchange (RFC 4253 §4.2)."""
        with socket.create_connection((host, port), timeout=BANNER_TIMEOUT) as s:
            return s.recv(256).decode(errors="replace").strip()

    def _grab_http(self, host: str, port: int) -> str:
        """
        Send a minimal HTTP HEAD request and extract the Server header.
        The Server header often contains the exact Apache/nginx version.
        """
        with socket.create_connection((host, port), timeout=BANNER_TIMEOUT) as s:
            s.sendall(b"HEAD / HTTP/1.0\r\nHost: " + host.encode() + b"\r\n\r\n")
            response = s.recv(2048).decode(errors="replace")
        server_match = re.search(r"Server:\s*(.+)", response)
        return server_match.group(1).strip() if server_match else response.split("\r\n")[0]

    def _grab_raw(self, host: str, port: int) -> str:
        """Generic TCP banner grab — read whatever the server sends first."""
        with socket.create_connection((host, port), timeout=BANNER_TIMEOUT) as s:
            return s.recv(512).decode(errors="replace").strip()

    def _check_known_vuln(self, port_info: PortInfo, banner: str) -> None:
        """
        Check banner against KNOWN_VULNERABLE patterns.
        Logs a conspicuous warning so it stands out in a demo.
        """
        for pattern, (cve, msf_module) in KNOWN_VULNERABLE.items():
            if re.search(pattern, banner, re.IGNORECASE):
                logger.warning(
                    f"[!!!] VULNERABLE SERVICE DETECTED\n"
                    f"      Port:    {port_info.port}/{port_info.protocol}\n"
                    f"      Banner:  {banner}\n"
                    f"      CVE:     {cve}\n"
                    f"      Module:  {msf_module or 'N/A'}"
                )
                port_info.cpe = cve  # Re-purpose cpe field to carry CVE for vuln_mapper
                break
