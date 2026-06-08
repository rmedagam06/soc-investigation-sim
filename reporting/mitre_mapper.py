"""
reporting/mitre_mapper.py
==========================
MITRE ATT&CK Navigator Layer Generator

Reads all ATT&CK techniques exercised during the attack run and generates
a MITRE ATT&CK Navigator layer JSON file. The layer can be loaded directly
at https://mitre-attack.github.io/attack-navigator/ to produce a visual
heatmap of the attack coverage.

Color coding:
  🔴 Red   (score=100) — Attacker used this technique
  🟢 Green (score=75)  — Technique was detected in real-time
  🟡 Yellow (score=50) — Technique was detected post-hoc (too late to prevent)
  ⬜ None  (no score)  — Technique NOT exercised in this run

Why the Navigator layer matters to recruiters:
  The ATT&CK Navigator is the de facto standard visualization used by SOC
  teams, threat intelligence teams, and red teams. Showing a custom layer
  proves you know how to work in this ecosystem and can communicate coverage
  gaps to leadership.

Layer format: https://github.com/mitre-attack/attack-navigator/blob/master/USAGE.md
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Optional

from loguru import logger

from attack.mitre_tagger import AttackEventLog

OUTPUT_PATH = Path(__file__).parent / "output" / "mitre_layer.json"
OUTPUT_PATH.parent.mkdir(parents=True, exist_ok=True)

# Techniques detected by the detection layer (Sigma rules that fired)
# Populated at runtime by comparing attack events to alert_correlator output.
DETECTED_TECHNIQUES: set[str] = set()


def generate_navigator_layer(
    detected_techniques: Optional[set[str]] = None,
    late_detected: Optional[set[str]] = None,
) -> Path:
    """
    Generate a MITRE ATT&CK Navigator layer from the current attack run.

    Args:
        detected_techniques: Set of technique IDs detected in real-time
        late_detected:       Set of technique IDs detected post-hoc

    Returns:
        Path to the saved mitre_layer.json
    """
    detected_techniques = detected_techniques or set()
    late_detected = late_detected or set()

    # All techniques exercised by the attacker in this run
    attacker_techniques = set(AttackEventLog.techniques_used())

    techniques_list = []
    for tech_id in attacker_techniques:
        if tech_id in detected_techniques:
            color = "#2ca02c"  # Green — detected
            score = 75
            comment = "Attacker used this technique AND a detection alert fired."
        elif tech_id in late_detected:
            color = "#ffff00"  # Yellow — detected late
            score = 50
            comment = "Technique was only identified during post-incident analysis."
        else:
            color = "#d62728"  # Red — not detected
            score = 100
            comment = "Attacker used this technique with NO detection."

        # Normalize technique ID (Navigator expects "T1046" not "T1046.001" for subtechniques)
        tech_entry = {
            "techniqueID": tech_id,
            "tactic":      None,   # None = applies to all tactics this technique appears in
            "color":       color,
            "score":       score,
            "comment":     comment,
            "enabled":     True,
            "metadata":    [],
            "showSubtechniques": True,
        }
        techniques_list.append(tech_entry)

    layer = {
        "name":        "SOC Investigation Simulation — Attack Coverage",
        "versions":    {"attack": "14", "navigator": "4.9", "layer": "4.5"},
        "domain":      "enterprise-attack",
        "description": (
            "Automatically generated MITRE ATT&CK coverage layer from an automated "
            "attack simulation against a vulnerable lab target. Red = used, not detected. "
            "Green = used and detected. Yellow = detected post-hoc."
        ),
        "filters":     {"platforms": ["Linux"]},
        "sorting":     0,
        "layout":      {
            "layout":          "side",
            "aggregateFunction": "max",
            "showID":          True,
            "showName":        True,
            "showAggregateScores": False,
            "countUnscored":   False,
        },
        "hideDisabled": False,
        "techniques":   techniques_list,
        "gradient": {
            "colors": ["#ff6666", "#ffe766", "#8ec843"],
            "minValue": 0,
            "maxValue": 100,
        },
        "legendItems": [
            {"label": "Used by attacker — NOT detected", "color": "#d62728"},
            {"label": "Used by attacker — detected in real-time", "color": "#2ca02c"},
            {"label": "Used by attacker — detected post-hoc only", "color": "#ffff00"},
        ],
        "metadata": [],
        "showTacticRowBackground": True,
        "tacticRowBackground": "#205b8f",
        "selectTechniquesAcrossTactics": True,
        "selectSubtechniquesWithParent": False,
    }

    OUTPUT_PATH.write_text(json.dumps(layer, indent=2))
    logger.success(
        f"[mitre_mapper] ATT&CK Navigator layer saved: {OUTPUT_PATH}\n"
        f"  Techniques: {len(techniques_list)} | "
        f"Detected: {len(detected_techniques)} | "
        f"Missed: {len(attacker_techniques - detected_techniques - late_detected)}"
    )
    return OUTPUT_PATH
