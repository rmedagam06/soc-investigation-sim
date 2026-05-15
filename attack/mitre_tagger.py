"""
attack/mitre_tagger.py
======================
MITRE ATT&CK Decorator and Event Log

Every attack function in this project is decorated with @mitre() to:
  1. Log the technique to a structured NDJSON event log (consumed by Logstash).
  2. Track which ATT&CK techniques were exercised (for the Navigator layer).
  3. Produce a machine-readable audit trail linking attacker actions to defender evidence.

MITRE ATT&CK is a publicly available knowledge base of adversary tactics,
techniques, and procedures (TTPs) observed in real-world attacks. Using it as
a common language allows blue teams and red teams to speak precisely about
what happened, without ambiguity.

Usage:
    @mitre("T1046", "Discovery", "Network Service Discovery")
    def scan_ports(target: str) -> ReconResult:
        ...

The decorator logs a structured event BEFORE and AFTER the function runs,
capturing both the intent and the outcome (success/failure + return value summary).
"""

from __future__ import annotations

import functools
import json
import os
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from loguru import logger


# Where the NDJSON event log is written.
# Logstash reads this file via the msf-events.conf pipeline.
EVENT_LOG_PATH = Path(__file__).parent.parent / "attack" / "attack_events.ndjson"


class AttackEventLog:
    """
    Singleton that accumulates all @mitre-tagged attack events for the
    current run. Writes each event to NDJSON immediately (so the log is
    available even if the run crashes mid-chain).
    """

    _events: list[dict] = []

    @classmethod
    def record(cls, event: dict) -> None:
        cls._events.append(event)
        # Append-write immediately for crash safety and real-time Logstash ingestion.
        with open(EVENT_LOG_PATH, "a") as f:
            f.write(json.dumps(event) + "\n")
        logger.debug(f"[ATT&CK] {event['technique_id']} — {event['description']}")

    @classmethod
    def all_events(cls) -> list[dict]:
        return list(cls._events)

    @classmethod
    def techniques_used(cls) -> list[str]:
        return list({e["technique_id"] for e in cls._events})

    @classmethod
    def clear(cls) -> None:
        """Clear in-memory log (does not delete the NDJSON file)."""
        cls._events.clear()


def mitre(
    technique_id: str,
    tactic: str,
    technique_name: str = "",
    phase: str = "",
) -> Callable:
    """
    Decorator factory. Wraps any attack function to automatically log
    a MITRE ATT&CK-tagged event before and after execution.

    Args:
        technique_id:   ATT&CK technique ID, e.g. "T1046" or "T1548.001"
        tactic:         ATT&CK tactic name, e.g. "Discovery"
        technique_name: Human-readable technique name (optional; used in reports)
        phase:          Kill chain phase label (optional; e.g. "recon", "exploitation")

    Example:
        @mitre("T1046", "Discovery", "Network Service Discovery", phase="recon")
        def scan_ports(target: str) -> ReconResult:
            ...
    """
    def decorator(fn: Callable) -> Callable:
        @functools.wraps(fn)
        def wrapper(*args, **kwargs) -> Any:
            event_id = str(uuid.uuid4())
            ts = datetime.now(timezone.utc).isoformat()

            # Log BEFORE execution — captures attacker intent.
            start_event = {
                "event_id":      event_id,
                "timestamp":     ts,
                "technique_id":  technique_id,
                "technique_name": technique_name or fn.__name__,
                "tactic":        tactic,
                "phase":         phase or _infer_phase(tactic),
                "function":      fn.__qualname__,
                "outcome":       "started",
                "description":   f"Initiating {technique_name or fn.__name__} ({technique_id})",
                "data_source":   "metasploit",
            }
            AttackEventLog.record(start_event)

            start_time = time.monotonic()
            try:
                result = fn(*args, **kwargs)
                elapsed = round(time.monotonic() - start_time, 3)

                # Log AFTER execution — captures outcome.
                end_event = {
                    **start_event,
                    "timestamp":   datetime.now(timezone.utc).isoformat(),
                    "outcome":     "success",
                    "duration_s":  elapsed,
                    "description": f"Completed {technique_name or fn.__name__} ({technique_id}) in {elapsed}s",
                }
                AttackEventLog.record(end_event)
                return result

            except Exception as exc:
                elapsed = round(time.monotonic() - start_time, 3)
                error_event = {
                    **start_event,
                    "timestamp":   datetime.now(timezone.utc).isoformat(),
                    "outcome":     "failure",
                    "duration_s":  elapsed,
                    "error":       str(exc),
                    "description": f"Failed {technique_name or fn.__name__} ({technique_id}): {exc}",
                }
                AttackEventLog.record(error_event)
                raise

        # Attach metadata to the wrapper so it's introspectable.
        wrapper.mitre_technique_id = technique_id
        wrapper.mitre_tactic = tactic
        wrapper.mitre_technique_name = technique_name
        return wrapper

    return decorator


def _infer_phase(tactic: str) -> str:
    """Map ATT&CK tactic name to a kill chain phase label."""
    mapping = {
        "Reconnaissance":        "recon",
        "Resource Development":  "recon",
        "Initial Access":        "exploitation",
        "Execution":             "exploitation",
        "Persistence":           "post_exploitation",
        "Privilege Escalation":  "post_exploitation",
        "Defense Evasion":       "post_exploitation",
        "Credential Access":     "post_exploitation",
        "Discovery":             "recon",
        "Lateral Movement":      "post_exploitation",
        "Collection":            "post_exploitation",
        "Command and Control":   "post_exploitation",
        "Exfiltration":          "exfiltration",
        "Impact":                "impact",
    }
    return mapping.get(tactic, "unknown")
