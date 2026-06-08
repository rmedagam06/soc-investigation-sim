"""
timeline/log_ingestor.py
=========================
Multi-Source Log Ingestor

Pulls events from all evidence sources and normalizes them to IncidentEvent
objects using the schema defined in event_schema.py.

Sources:
  1. Attack event NDJSON (attack/attack_events.ndjson) — Metasploit ground truth
  2. Elasticsearch (soc-suricata-*, soc-zeek-*, soc-host-logs-*) — SIEM data
  3. Suricata EVE JSON file (direct read as fallback if ELK is unavailable)

The ingestor is designed to be resilient: if one source fails (ELK not up,
PCAP not yet analyzed), it logs a warning and continues with available data.
This allows partial timeline generation even in degraded lab conditions.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Optional

from elasticsearch import Elasticsearch, ElasticsearchException
from loguru import logger

from timeline.event_schema import IncidentEvent, EventSource


# Default paths — can be overridden via constructor
ATTACK_LOG_PATH = Path(__file__).parent.parent / "attack" / "attack_events.ndjson"
SURICATA_EVE_PATH = Path("/var/log/ids/suricata/eve.json")


class LogIngestor:
    """
    Reads all evidence sources and returns a unified list of IncidentEvents.
    """

    def __init__(
        self,
        es_url: str = "http://localhost:9200",
        es_password: str = "changeme_elk",
        attack_log_path: Optional[Path] = None,
        suricata_path: Optional[Path] = None,
        time_window_hours: int = 24,
    ):
        self.es_url = es_url
        self.es_password = es_password
        self.attack_log_path = attack_log_path or ATTACK_LOG_PATH
        self.suricata_path = suricata_path or SURICATA_EVE_PATH
        self.time_window_hours = time_window_hours
        self._events: list[IncidentEvent] = []

    def ingest_all(self) -> list[IncidentEvent]:
        """
        Pull from all sources. Returns all events merged and sorted by timestamp.
        """
        self._ingest_attack_log()
        self._ingest_elasticsearch()
        self._ingest_suricata_file()

        # Sort chronologically
        self._events.sort(key=lambda e: e.timestamp)
        logger.success(f"[ingestor] Ingested {len(self._events)} total events across all sources.")
        return self._events

    def _ingest_attack_log(self) -> None:
        """Read the Metasploit NDJSON event log — highest confidence events."""
        if not self.attack_log_path.exists():
            logger.warning(f"[ingestor] Attack log not found: {self.attack_log_path}")
            return

        count = 0
        for line in self.attack_log_path.read_text().splitlines():
            try:
                raw = json.loads(line)
                event = IncidentEvent.from_attack_log(raw)
                self._events.append(event)
                count += 1
            except (json.JSONDecodeError, Exception) as e:
                logger.debug(f"[ingestor] Skipping malformed attack log line: {e}")

        logger.info(f"[ingestor] Attack log: {count} events ingested.")

    def _ingest_elasticsearch(self) -> None:
        """Pull Suricata alerts and Zeek notices from ELK."""
        try:
            es = Elasticsearch(
                [self.es_url],
                basic_auth=("elastic", self.es_password),
                verify_certs=False,
                request_timeout=30,
            )
            if not es.ping():
                logger.warning("[ingestor] Elasticsearch not reachable — skipping ELK ingest.")
                return
        except ElasticsearchException as e:
            logger.warning(f"[ingestor] Cannot connect to ELK: {e}")
            return

        # Suricata alerts
        count = self._query_elk(es, "soc-suricata-*", "suricata", IncidentEvent.from_suricata)
        logger.info(f"[ingestor] Suricata (ELK): {count} events.")

        # Zeek notices
        count = self._query_elk(
            es, "soc-zeek-*", "zeek", IncidentEvent.from_zeek,
            extra_filter={"term": {"zeek_log_type": "notice"}}
        )
        logger.info(f"[ingestor] Zeek notices (ELK): {count} events.")

    def _query_elk(
        self,
        es: Elasticsearch,
        index: str,
        source_label: str,
        factory,
        extra_filter: Optional[dict] = None,
    ) -> int:
        from datetime import datetime, timedelta
        since = (datetime.utcnow() - timedelta(hours=self.time_window_hours)).isoformat()

        must = [{"range": {"@timestamp": {"gte": since}}}]
        if extra_filter:
            must.append(extra_filter)

        try:
            resp = es.search(
                index=index,
                body={
                    "query": {"bool": {"must": must}},
                    "size": 2000,
                    "sort": [{"@timestamp": {"order": "asc"}}],
                },
            )
        except ElasticsearchException as e:
            logger.debug(f"[ingestor] ELK query failed for {index}: {e}")
            return 0

        count = 0
        for hit in resp["hits"]["hits"]:
            try:
                event = factory(hit["_source"])
                self._events.append(event)
                count += 1
            except Exception as e:
                logger.debug(f"[ingestor] Failed to parse hit from {index}: {e}")

        return count

    def _ingest_suricata_file(self) -> None:
        """
        Fallback: read Suricata EVE JSON directly from the file system.
        Used when Logstash/Filebeat has not yet shipped logs to ELK.
        """
        if not self.suricata_path.exists():
            return

        count = 0
        for line in self.suricata_path.read_text().splitlines():
            try:
                raw = json.loads(line)
                if raw.get("event_type") != "alert":
                    continue
                event = IncidentEvent.from_suricata(raw)
                # Only add if not already ingested from ELK (de-dup by content)
                if not any(e.timestamp == event.timestamp and e.source == event.source for e in self._events):
                    self._events.append(event)
                    count += 1
            except json.JSONDecodeError:
                pass

        if count:
            logger.info(f"[ingestor] Suricata file fallback: {count} additional events.")
