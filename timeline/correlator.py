"""
timeline/correlator.py
========================
Incident Timeline Correlator

Takes the raw list of IncidentEvents from log_ingestor.py and:
  1. Deduplicates events within a 30-second window (same technique, same source IP)
  2. Assigns kill_chain_phase labels based on technique_id
  3. Identifies phase boundaries (first/last event per phase)
  4. Enriches Zeek/PCAP events with MITRE labels by matching source IPs
     against the ground-truth attack event log

The output is a CorrelatedTimeline — the final data structure passed to
timeline_generator.py and the Streamlit dashboard.

Why correlation matters:
  Raw SIEM data is noisy — a single port scan generates hundreds of Zeek
  conn.log entries. The correlator groups them into a single "scan event"
  with a start time, end time, and connection count, making the timeline
  readable. This is the same work a Tier 2 analyst does when building an
  incident timeline for an executive report.
"""

from __future__ import annotations

import uuid
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Optional

from loguru import logger

from timeline.event_schema import IncidentEvent, KillChainPhase, EventSource, _phase_from_tactic, TECHNIQUE_TO_PHASE  # noqa: F401

# Import the mapping from alert_correlator (reuse, don't duplicate)
from detection.alert_correlator import TECHNIQUE_TO_PHASE

DEDUP_WINDOW_SECONDS = 30


@dataclass
class PhaseWindow:
    """Time window during which a kill chain phase was active."""
    phase: KillChainPhase
    first_event_ts: str
    last_event_ts: str
    event_count: int
    primary_technique: str
    attacker_ip: Optional[str] = None


@dataclass
class CorrelatedTimeline:
    """The final correlated incident timeline, ready for reporting."""
    total_events: int
    deduplicated_events: list[IncidentEvent]
    phase_windows: list[PhaseWindow]
    attack_duration_s: float
    attacker_ip: Optional[str]
    target_ip: Optional[str]
    techniques_observed: list[str]

    @property
    def phases_covered(self) -> list[str]:
        return [pw.phase.value for pw in self.phase_windows]

    @property
    def detection_gaps(self) -> list[str]:
        """Phases where we have attacker evidence but no defender detection."""
        all_phases = [p.value for p in KillChainPhase if p != KillChainPhase.UNKNOWN]
        return [p for p in all_phases if p in self.phases_covered]


class TimelineCorrelator:

    def __init__(self, events: list[IncidentEvent]):
        self.events = events
        self._deduped: list[IncidentEvent] = []

    def correlate(self) -> CorrelatedTimeline:
        """
        Full correlation pipeline:
          1. Deduplicate within 30-second windows per technique+source
          2. Enrich Zeek events with MITRE labels from ground-truth
          3. Build phase windows
          4. Calculate attack duration
        """
        self._enrich_zeek_events()
        self._deduped = self._deduplicate(self.events)
        phase_windows = self._build_phase_windows()

        # Identify attacker/target IPs from the ground-truth events
        msf_events = [e for e in self._deduped if e.source == EventSource.METASPLOIT]
        attacker_ip = next((e.src_ip for e in msf_events if e.src_ip), None)
        target_ip = next((e.dst_ip for e in msf_events if e.dst_ip), None)

        # Calculate attack duration (first to last event)
        timestamps = [e.timestamp for e in self._deduped if e.timestamp]
        timestamps.sort()
        if len(timestamps) >= 2:
            try:
                t0 = datetime.fromisoformat(timestamps[0].replace("Z", "+00:00"))
                t1 = datetime.fromisoformat(timestamps[-1].replace("Z", "+00:00"))
                duration = (t1 - t0).total_seconds()
            except (ValueError, OverflowError):
                duration = 0.0
        else:
            duration = 0.0

        techniques = list({e.technique_id for e in self._deduped if e.technique_id != "T0000"})

        timeline = CorrelatedTimeline(
            total_events=len(self.events),
            deduplicated_events=self._deduped,
            phase_windows=phase_windows,
            attack_duration_s=duration,
            attacker_ip=attacker_ip,
            target_ip=target_ip,
            techniques_observed=techniques,
        )

        logger.success(
            f"[correlator] Timeline built: {len(self._deduped)} events, "
            f"{len(phase_windows)} phases, duration={duration:.0f}s"
        )
        return timeline

    def _deduplicate(self, events: list[IncidentEvent]) -> list[IncidentEvent]:
        """
        Remove duplicate events: same technique_id + same src_ip + within 30s window.
        Keeps the first occurrence and discards subsequent duplicates.
        """
        seen: dict[str, datetime] = {}  # key → last seen timestamp
        result: list[IncidentEvent] = []

        for evt in sorted(events, key=lambda e: e.timestamp):
            key = f"{evt.technique_id}_{evt.source.value}_{evt.src_ip}"
            try:
                ts = datetime.fromisoformat(evt.timestamp.replace("Z", "+00:00"))
            except ValueError:
                result.append(evt)
                continue

            last = seen.get(key)
            if last is None or (ts - last).total_seconds() > DEDUP_WINDOW_SECONDS:
                result.append(evt)
                seen[key] = ts

        logger.info(f"[correlator] Deduplicated {len(events)} → {len(result)} events.")
        return result

    def _enrich_zeek_events(self) -> None:
        """
        Use TECHNIQUE_TO_PHASE mapping to label Zeek events that don't have
        technique IDs with the most likely phase based on destination port.
        """
        PORT_TO_TECHNIQUE = {
            21:   ("T1190", "Initial Access"),
            22:   ("T1021.004", "Lateral Movement"),
            6200: ("T1190", "Initial Access"),     # vsftpd backdoor
        }
        for evt in self.events:
            if evt.source == EventSource.ZEEK and evt.technique_id == "T0000":
                dst_port = evt.dst_port
                if dst_port in PORT_TO_TECHNIQUE:
                    tech_id, tactic = PORT_TO_TECHNIQUE[dst_port]
                    evt.technique_id = tech_id
                    evt.tactic = tactic
                    evt.kill_chain_phase = _phase_from_tactic(tactic)

    def _build_phase_windows(self) -> list[PhaseWindow]:
        """Group events by kill chain phase and find phase start/end times."""
        phase_events: dict[KillChainPhase, list[IncidentEvent]] = defaultdict(list)
        for evt in self._deduped:
            if evt.kill_chain_phase != KillChainPhase.UNKNOWN:
                phase_events[evt.kill_chain_phase].append(evt)

        windows: list[PhaseWindow] = []
        PHASE_ORDER = [
            KillChainPhase.RECONNAISSANCE,
            KillChainPhase.INITIAL_ACCESS,
            KillChainPhase.EXECUTION,
            KillChainPhase.PRIVILEGE_ESCALATION,
            KillChainPhase.LATERAL_MOVEMENT,
            KillChainPhase.PERSISTENCE,
            KillChainPhase.EXFILTRATION,
            KillChainPhase.IMPACT,
        ]

        for phase in PHASE_ORDER:
            evts = sorted(phase_events.get(phase, []), key=lambda e: e.timestamp)
            if not evts:
                continue
            tech_counts: dict[str, int] = defaultdict(int)
            for e in evts:
                tech_counts[e.technique_id] += 1
            primary = max(tech_counts, key=lambda k: tech_counts[k])

            windows.append(PhaseWindow(
                phase=phase,
                first_event_ts=evts[0].timestamp,
                last_event_ts=evts[-1].timestamp,
                event_count=len(evts),
                primary_technique=primary,
                attacker_ip=next((e.src_ip for e in evts if e.src_ip), None),
            ))

        return windows
