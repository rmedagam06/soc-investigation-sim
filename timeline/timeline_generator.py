"""
timeline/timeline_generator.py
================================
Incident Timeline Generator

Converts a CorrelatedTimeline into two output formats:
  1. timeline.json — machine-readable for dashboard and reporting
  2. timeline.html — interactive vis.js timeline that works standalone
     (no server required — opens directly in a browser)

The HTML timeline is the primary demo artifact for recruiter presentations.
Clicking any event opens an evidence popup with the raw log line, source,
and MITRE technique link. Phase bands visually group the attack stages.

vis.js Timeline (https://visjs.github.io/vis-timeline/) is a JavaScript
library that renders interactive timelines in the browser. We embed it via
CDN so the HTML file is fully self-contained.
"""

from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path
from textwrap import dedent
from typing import Optional

from loguru import logger

from timeline.correlator import CorrelatedTimeline
from timeline.event_schema import KillChainPhase

OUTPUT_DIR = Path(__file__).parent.parent / "reporting" / "output"
OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

# Color scheme: one color per kill chain phase
PHASE_COLORS = {
    "Reconnaissance":       "#6c757d",   # Gray
    "Initial Access":       "#dc3545",   # Red
    "Execution":            "#fd7e14",   # Orange
    "Privilege Escalation": "#ffc107",   # Yellow
    "Lateral Movement":     "#20c997",   # Teal
    "Persistence":          "#0dcaf0",   # Cyan
    "Exfiltration":         "#d63384",   # Pink
    "Impact":               "#6f42c1",   # Purple
    "Unknown":              "#adb5bd",   # Light gray
}

SEVERITY_ICONS = {
    "critical": "🔴",
    "high":     "🟠",
    "medium":   "🟡",
    "low":      "🔵",
    "info":     "⚪",
}


class TimelineGenerator:

    def __init__(self, timeline: CorrelatedTimeline):
        self.timeline = timeline

    def generate_all(self) -> tuple[Path, Path]:
        """Generate both JSON and HTML outputs. Returns (json_path, html_path)."""
        json_path = self._write_json()
        html_path = self._write_html()
        return json_path, html_path

    def _write_json(self) -> Path:
        """Serialize the CorrelatedTimeline to JSON."""
        path = OUTPUT_DIR / "timeline.json"
        data = {
            "meta": {
                "generated_at":    datetime.utcnow().isoformat() + "Z",
                "total_events":    self.timeline.total_events,
                "attack_duration_s": self.timeline.attack_duration_s,
                "attacker_ip":     self.timeline.attacker_ip,
                "target_ip":       self.timeline.target_ip,
                "techniques":      self.timeline.techniques_observed,
                "phases":          self.timeline.phases_covered,
            },
            "phase_windows": [
                {
                    "phase":            pw.phase.value,
                    "first_seen":       pw.first_event_ts,
                    "last_seen":        pw.last_event_ts,
                    "event_count":      pw.event_count,
                    "primary_technique": pw.primary_technique,
                }
                for pw in self.timeline.phase_windows
            ],
            "events": [
                {
                    **evt.to_dict(),
                    # Truncate raw_evidence for JSON size
                    "raw_evidence_preview": str(evt.raw_evidence)[:300],
                }
                for evt in self.timeline.deduplicated_events
            ],
        }
        path.write_text(json.dumps(data, indent=2))
        logger.success(f"[timeline] JSON saved: {path}")
        return path

    def _write_html(self) -> Path:
        """
        Generate an interactive vis.js timeline HTML file.
        All data is embedded inline — no external server needed.
        """
        path = OUTPUT_DIR / "timeline.html"

        # Build vis.js items array from events
        items = []
        for i, evt in enumerate(self.timeline.deduplicated_events):
            color = PHASE_COLORS.get(evt.kill_chain_phase.value, "#adb5bd")
            icon = SEVERITY_ICONS.get(evt.severity, "⚪")
            technique_url = f"https://attack.mitre.org/techniques/{evt.technique_id.replace('.', '/')}/"

            # Evidence popup content (HTML string)
            evidence_html = (
                f"<b>{icon} {evt.technique_id} — {evt.kill_chain_phase.value}</b><br>"
                f"<i>{evt.description}</i><br><br>"
                f"<b>Source:</b> {evt.source.value}<br>"
                f"<b>Confidence:</b> {evt.confidence}%<br>"
                f"<b>Severity:</b> {evt.severity}<br>"
                f"<b>Src IP:</b> {evt.src_ip or 'N/A'}<br>"
                f"<b>ATT&CK:</b> <a href='{technique_url}' target='_blank'>{evt.technique_id}</a>"
            ).replace("'", "\\'").replace("\n", "")

            items.append({
                "id":      i,
                "content": f"{icon} {evt.technique_id}",
                "start":   evt.timestamp,
                "title":   evidence_html,
                "style":   f"background-color: {color}; border-color: {color}; color: white;",
                "group":   evt.kill_chain_phase.value,
            })

        # Build vis.js groups (one per kill chain phase)
        groups = [
            {"id": phase, "content": phase}
            for phase in PHASE_COLORS.keys()
            if phase in self.timeline.phases_covered
        ]

        items_json = json.dumps(items)
        groups_json = json.dumps(groups)

        html = dedent(f"""
        <!DOCTYPE html>
        <html lang="en">
        <head>
            <meta charset="UTF-8">
            <title>SOC Investigation — Incident Timeline</title>
            <script src="https://unpkg.com/vis-timeline@7.7.3/standalone/umd/vis-timeline-graph2d.min.js"></script>
            <link href="https://unpkg.com/vis-timeline@7.7.3/styles/vis-timeline-graph2d.min.css" rel="stylesheet">
            <style>
                body {{ font-family: 'Segoe UI', sans-serif; margin: 0; background: #1a1a2e; color: #eee; }}
                #header {{ padding: 20px 30px; background: #16213e; border-bottom: 2px solid #0f3460; }}
                h1 {{ margin: 0; color: #e94560; font-size: 1.5em; }}
                .meta {{ font-size: 0.85em; color: #888; margin-top: 8px; }}
                #timeline {{ height: 600px; background: #0f3460; border: none; }}
                .vis-item {{ border-radius: 4px; font-size: 11px; }}
                .vis-tooltip {{ background: #16213e !important; color: #eee !important;
                                border: 1px solid #e94560 !important; max-width: 350px; padding: 10px; }}
                #legend {{ padding: 15px 30px; display: flex; gap: 15px; flex-wrap: wrap; }}
                .badge {{ padding: 4px 10px; border-radius: 12px; font-size: 12px; color: white; }}
            </style>
        </head>
        <body>
        <div id="header">
            <h1>SOC Investigation — Incident Timeline</h1>
            <div class="meta">
                Attacker: {self.timeline.attacker_ip or 'N/A'} |
                Target: {self.timeline.target_ip or 'N/A'} |
                Duration: {self.timeline.attack_duration_s:.0f}s |
                Events: {self.timeline.total_events} (deduplicated: {len(self.timeline.deduplicated_events)}) |
                Phases: {len(self.timeline.phases_covered)}
            </div>
        </div>
        <div id="legend">
            {"".join(f'<span class="badge" style="background:{c}">{p}</span>' for p, c in PHASE_COLORS.items() if p in self.timeline.phases_covered)}
        </div>
        <div id="timeline"></div>
        <script>
            const items = new vis.DataSet({items_json});
            const groups = new vis.DataSet({groups_json});
            const container = document.getElementById("timeline");
            const options = {{
                stack: false,
                groupOrder: "id",
                tooltip: {{ followMouse: true, overflowMethod: "cap" }},
                zoomMin: 1000,
                zoomMax: 1000 * 60 * 60 * 24,
            }};
            const timeline = new vis.Timeline(container, items, groups, options);
        </script>
        </body>
        </html>
        """).strip()

        path.write_text(html)
        logger.success(f"[timeline] Interactive HTML saved: {path}")
        return path
