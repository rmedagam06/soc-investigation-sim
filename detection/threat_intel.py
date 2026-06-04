"""
detection/threat_intel.py
===========================
Threat Intelligence Enrichment

Queries external threat intelligence APIs to enrich IOC indicators with
reputation data. This demonstrates the threat intel integration work that
SOC analysts do daily.

APIs used:
  - AbuseIPDB: IP reputation (abuse confidence score 0-100)
  - VirusTotal: IP/domain/file hash reputation (malicious vote count)

Both APIs require free API keys (set in .env). The enrichment is optional —
if keys are absent, this module logs a warning and skips enrichment gracefully.
This is important for a lab environment that may be offline.

Why threat intel enrichment matters:
  An attacker IP with a high AbuseIPDB confidence score means the IP has been
  reported as malicious by other organizations. In a real SOC, this correlation
  can immediately elevate alert severity and trigger escalation procedures.
  Similarly, a file hash that VirusTotal already flags as malware confirms
  that the attacker used known-bad tooling.
"""

from __future__ import annotations

import os
import time
from typing import Optional

import requests
from loguru import logger
from tenacity import retry, stop_after_attempt, wait_fixed

from detection.ioc_extractor import IOCReport, IPIndicator


ABUSEIPDB_URL = "https://api.abuseipdb.com/api/v2/check"
VIRUSTOTAL_IP_URL = "https://www.virustotal.com/api/v3/ip_addresses/{ip}"
VIRUSTOTAL_HASH_URL = "https://www.virustotal.com/api/v3/files/{hash}"


class ThreatIntelEnricher:
    """
    Enriches an IOCReport with reputation data from external APIs.
    Call enrich(report) — it modifies the report in place.
    """

    def __init__(
        self,
        abuseipdb_key: Optional[str] = None,
        virustotal_key: Optional[str] = None,
    ):
        self.abuseipdb_key = abuseipdb_key or os.environ.get("ABUSEIPDB_API_KEY", "")
        self.vt_key = virustotal_key or os.environ.get("VIRUSTOTAL_API_KEY", "")
        self._request_count = 0   # Track to avoid rate-limit issues

    def enrich(self, report: IOCReport) -> IOCReport:
        """Enrich all IPs and hashes in the report. Modifies in place."""
        if not self.abuseipdb_key and not self.vt_key:
            logger.warning(
                "[threat_intel] No API keys configured. Skipping enrichment. "
                "Set ABUSEIPDB_API_KEY and/or VIRUSTOTAL_API_KEY in .env to enable."
            )
            return report

        for ip_indicator in report.ips:
            self._enrich_ip(ip_indicator)
            time.sleep(0.5)  # AbuseIPDB free tier: 1000 requests/day

        for hash_indicator in report.hashes:
            rep = self._lookup_hash(hash_indicator.hash_value)
            if rep:
                hash_indicator.vt_result = rep

        return report

    @retry(stop=stop_after_attempt(3), wait=wait_fixed(2))
    def _enrich_ip(self, indicator: IPIndicator) -> None:
        """Query AbuseIPDB and VirusTotal for an IP's reputation."""
        if self.abuseipdb_key:
            try:
                resp = requests.get(
                    ABUSEIPDB_URL,
                    headers={"Key": self.abuseipdb_key, "Accept": "application/json"},
                    params={"ipAddress": indicator.ip, "maxAgeInDays": "90"},
                    timeout=10,
                )
                if resp.ok:
                    data = resp.json().get("data", {})
                    indicator.reputation["abuseipdb"] = {
                        "confidence_score":   data.get("abuseConfidenceScore", 0),
                        "total_reports":      data.get("totalReports", 0),
                        "country_code":       data.get("countryCode", ""),
                        "isp":                data.get("isp", ""),
                        "usage_type":         data.get("usageType", ""),
                        "last_reported_at":   data.get("lastReportedAt", ""),
                    }
                    score = indicator.reputation["abuseipdb"]["confidence_score"]
                    if score > 50:
                        logger.warning(
                            f"[threat_intel] {indicator.ip} has AbuseIPDB score {score}/100 — MALICIOUS"
                        )
            except requests.RequestException as e:
                logger.debug(f"[threat_intel] AbuseIPDB lookup failed for {indicator.ip}: {e}")

        if self.vt_key:
            try:
                resp = requests.get(
                    VIRUSTOTAL_IP_URL.format(ip=indicator.ip),
                    headers={"x-apikey": self.vt_key},
                    timeout=10,
                )
                if resp.ok:
                    stats = resp.json().get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
                    indicator.reputation["virustotal"] = {
                        "malicious":   stats.get("malicious", 0),
                        "suspicious":  stats.get("suspicious", 0),
                        "harmless":    stats.get("harmless", 0),
                        "undetected":  stats.get("undetected", 0),
                    }
            except requests.RequestException as e:
                logger.debug(f"[threat_intel] VT lookup failed for {indicator.ip}: {e}")

    @retry(stop=stop_after_attempt(2), wait=wait_fixed(1))
    def _lookup_hash(self, hash_value: str) -> Optional[dict]:
        """Query VirusTotal for a file hash."""
        if not self.vt_key:
            return None
        try:
            resp = requests.get(
                VIRUSTOTAL_HASH_URL.format(hash=hash_value),
                headers={"x-apikey": self.vt_key},
                timeout=10,
            )
            if resp.ok:
                attrs = resp.json().get("data", {}).get("attributes", {})
                return {
                    "name":         attrs.get("meaningful_name", ""),
                    "type":         attrs.get("type_description", ""),
                    "malicious":    attrs.get("last_analysis_stats", {}).get("malicious", 0),
                    "tags":         attrs.get("tags", []),
                }
        except requests.RequestException:
            pass
        return None
