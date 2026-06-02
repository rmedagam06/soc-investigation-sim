"""
detection/capture/pcap_capturer.py
====================================
PCAP Capture Orchestrator

Wraps tshark (the CLI version of Wireshark) to capture all network traffic
on the IDS container's attack_net interface for the duration of the attack.

Why tshark instead of Scapy?
  tshark runs as a kernel-space packet capture daemon — it has much lower
  overhead than Python-based capture and can handle sustained high-bandwidth
  traffic without packet loss. Scapy is used in pcap_analyzer.py for parsing
  after the fact, where performance is less critical.

The output PCAP is the primary forensic artifact for the incident:
  - It contains every packet exchanged between attacker and target.
  - It can be loaded into Wireshark for manual analysis.
  - pcap_analyzer.py automatically extracts IOCs from it.
  - It is bundled into the evidence ZIP by evidence_locker.py.
"""

from __future__ import annotations

import subprocess
import signal
import time
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from loguru import logger

EVIDENCE_DIR = Path(__file__).parent / "evidence"
EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)


class PcapCapturer:
    """
    Context manager that starts tshark before the attack and stops it after.

    Usage:
        with PcapCapturer(interface="eth0") as cap:
            run_full_chain(...)
        pcap_path = cap.pcap_path
    """

    def __init__(self, interface: str = "eth0", capture_filter: str = ""):
        self.interface = interface
        self.capture_filter = capture_filter
        self._process: Optional[subprocess.Popen] = None
        self.pcap_path: Optional[Path] = None

    def __enter__(self) -> "PcapCapturer":
        self.start()
        return self

    def __exit__(self, *args) -> None:
        self.stop()

    def start(self) -> None:
        """
        Start tshark in background capture mode.

        Flags:
          -i: interface to capture on
          -w: output PCAP file path
          -b filesize:204800: ring buffer (200MB max per file, prevents disk fill)
          -q: quiet mode (no per-packet output to stdout)
        """
        ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        self.pcap_path = EVIDENCE_DIR / f"attack_capture_{ts}.pcap"

        cmd = [
            "tshark",
            "-i", self.interface,
            "-w", str(self.pcap_path),
            "-b", "filesize:204800",   # 200MB ring buffer limit
            "-q",                       # Suppress per-packet console output
        ]
        if self.capture_filter:
            cmd += ["-f", self.capture_filter]

        logger.info(f"[pcap] Starting tshark capture on {self.interface} → {self.pcap_path}")
        self._process = subprocess.Popen(
            cmd,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
        )
        time.sleep(1)  # Give tshark a moment to initialize the capture socket
        if self._process.poll() is not None:
            _, err = self._process.communicate()
            raise RuntimeError(f"tshark failed to start: {err.decode()}")

        logger.success(f"[pcap] Capture started (PID {self._process.pid})")

    def stop(self) -> None:
        """Stop tshark gracefully and flush the PCAP file."""
        if self._process and self._process.poll() is None:
            logger.info("[pcap] Stopping tshark capture...")
            self._process.send_signal(signal.SIGTERM)
            try:
                self._process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self._process.kill()

            file_size = self.pcap_path.stat().st_size if self.pcap_path.exists() else 0
            logger.success(f"[pcap] Capture saved: {self.pcap_path} ({file_size:,} bytes)")

    @property
    def is_running(self) -> bool:
        return self._process is not None and self._process.poll() is None
