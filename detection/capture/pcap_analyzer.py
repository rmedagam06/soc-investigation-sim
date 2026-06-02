"""
detection/capture/pcap_analyzer.py
=====================================
PCAP Forensic Analyzer

Parses the attack PCAP produced by pcap_capturer.py using PyShark
(Python wrapper around tshark's dissectors) to extract structured
forensic evidence.

What we extract:
  1. All TCP/UDP connections (src, dst, port, bytes, protocol)
  2. HTTP requests/responses (URI, method, status, server header)
  3. DNS queries (especially long names = DNS tunneling indicator)
  4. FTP session (commands, especially the :) backdoor trigger)
  5. The vsftpd backdoor handshake — port 6200 connection from target→attacker

The output (list of NetworkEvent objects) feeds into:
  - ioc_extractor.py (for IP/domain/hash extraction)
  - timeline/log_ingestor.py (for event correlation)
  - dashboard/pages/03_evidence.py (for the evidence gallery)
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

import pyshark
from loguru import logger


@dataclass
class NetworkEvent:
    """A single parsed network event from the PCAP."""
    timestamp: str
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: str
    bytes_transferred: int
    event_type: str           # "connection", "http", "dns", "ftp", "backdoor"
    detail: dict = field(default_factory=dict)
    ioc_flag: Optional[str] = None  # Populated if event matches an IOC pattern


class PcapAnalyzer:
    """
    Extracts structured forensic events from a PCAP file.
    """

    def __init__(self, pcap_path: str | Path):
        self.pcap_path = Path(pcap_path)
        self._events: list[NetworkEvent] = []

    def analyze(self) -> list[NetworkEvent]:
        """Parse the full PCAP and return all extracted events."""
        if not self.pcap_path.exists():
            raise FileNotFoundError(f"PCAP not found: {self.pcap_path}")

        logger.info(f"[pcap_analyzer] Analyzing {self.pcap_path} ...")

        # PyShark opens the file via tshark and yields packet objects.
        # display_filter limits to interesting protocols.
        cap = pyshark.FileCapture(
            str(self.pcap_path),
            display_filter="tcp or udp or dns or ftp or http",
            keep_packets=False,  # Don't hold all packets in memory
        )

        for pkt in cap:
            try:
                event = self._parse_packet(pkt)
                if event:
                    self._events.append(event)
                    self._flag_iocs(event)
            except Exception:
                pass  # Malformed packets are common in attack PCAPs

        cap.close()
        logger.success(f"[pcap_analyzer] Extracted {len(self._events)} events from PCAP.")
        return self._events

    def _parse_packet(self, pkt) -> Optional[NetworkEvent]:
        """Convert a PyShark packet to a NetworkEvent."""
        if not (hasattr(pkt, "ip") and (hasattr(pkt, "tcp") or hasattr(pkt, "udp"))):
            return None

        ts = str(pkt.sniff_time.isoformat()) if hasattr(pkt, "sniff_time") else datetime.now(timezone.utc).isoformat()
        proto = "tcp" if hasattr(pkt, "tcp") else "udp"
        transport = pkt.tcp if proto == "tcp" else pkt.udp
        src_port = int(transport.srcport)
        dst_port = int(transport.dstport)
        length = int(pkt.length) if hasattr(pkt, "length") else 0

        event = NetworkEvent(
            timestamp=ts,
            src_ip=str(pkt.ip.src),
            dst_ip=str(pkt.ip.dst),
            src_port=src_port,
            dst_port=dst_port,
            protocol=proto,
            bytes_transferred=length,
            event_type="connection",
        )

        # Enrich with application-layer details
        if hasattr(pkt, "http"):
            event.event_type = "http"
            event.detail = {
                "method":      getattr(pkt.http, "request_method", ""),
                "uri":         getattr(pkt.http, "request_uri", ""),
                "host":        getattr(pkt.http, "host", ""),
                "user_agent":  getattr(pkt.http, "user_agent", ""),
                "status_code": getattr(pkt.http, "response_code", ""),
                "server":      getattr(pkt.http, "server", ""),
            }
        elif hasattr(pkt, "dns"):
            event.event_type = "dns"
            event.detail = {
                "query":     getattr(pkt.dns, "qry_name", ""),
                "type":      getattr(pkt.dns, "qry_type", ""),
                "answer":    getattr(pkt.dns, "resp_name", ""),
            }
        elif hasattr(pkt, "ftp"):
            event.event_type = "ftp"
            event.detail = {
                "command":  getattr(pkt.ftp, "request_command", ""),
                "arg":      getattr(pkt.ftp, "request_arg", ""),
                "response": getattr(pkt.ftp, "response_code", ""),
            }

        return event

    def _flag_iocs(self, event: NetworkEvent) -> None:
        """Annotate events that match known attack IOC patterns."""
        # vsftpd backdoor: port 6200 connection from target to attacker
        if event.dst_port == 6200 or event.src_port == 6200:
            event.ioc_flag = "VSFTPD_BACKDOOR_PORT_6200"
            event.event_type = "backdoor"
            logger.warning(
                f"[pcap_analyzer] BACKDOOR TRAFFIC: {event.src_ip}:{event.src_port} → "
                f"{event.dst_ip}:{event.dst_port} (vsftpd CVE-2011-2523 port 6200)"
            )

        # DNS tunneling: queries with very long names (>50 chars)
        if event.event_type == "dns":
            query = event.detail.get("query", "")
            if len(query) > 50:
                event.ioc_flag = "DNS_TUNNELING_LONG_QUERY"
                logger.warning(f"[pcap_analyzer] LONG DNS QUERY ({len(query)} chars): {query[:60]}...")

        # HTTP POST to new external IP (exfiltration indicator)
        if event.event_type == "http" and event.detail.get("method") == "POST":
            if event.dst_ip.startswith("172.20.0"):
                event.ioc_flag = "HTTP_POST_EXFIL"
                logger.warning(f"[pcap_analyzer] HTTP POST to {event.dst_ip} — possible exfiltration")

    @property
    def events(self) -> list[NetworkEvent]:
        return self._events

    def ioc_events(self) -> list[NetworkEvent]:
        return [e for e in self._events if e.ioc_flag]
