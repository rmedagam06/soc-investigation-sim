"""
timeline/evidence_locker.py
=============================
Evidence Packaging & Chain of Custody

Bundles all forensic artifacts from the run into a timestamped ZIP archive
with a chain-of-custody manifest. The manifest records:
  - SHA-256 hash of each file (integrity verification)
  - Collection timestamp for each file
  - Source/description of each artifact

This mirrors real-world digital forensics practice:
  In a legal or compliance context, evidence must be verifiably intact.
  SHA-256 hashing each artifact at collection time ensures that any
  subsequent tampering (even a single byte change) is detectable.
  The ZIP archive + manifest is analogous to an "evidence bag" in
  physical forensics — a sealed container with a documented chain of custody.

The bundled artifacts are:
  - attack_events.ndjson: Full Metasploit attack log
  - timeline.json / timeline.html: Correlated timeline
  - ioc_report.json: Extracted IOCs
  - correlation_report.json: SIEM alert correlation
  - *.pcap: Raw packet capture (if present)
  - *.pdf: Generated reports (if present)
  - chain_of_custody.txt: This manifest
"""

from __future__ import annotations

import hashlib
import json
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from loguru import logger

OUTPUT_DIR = Path(__file__).parent.parent / "reporting" / "output"
ATTACK_DIR = Path(__file__).parent.parent / "attack"
PCAP_DIR = Path(__file__).parent.parent / "detection" / "capture" / "evidence"

ARTIFACT_PATHS = [
    ATTACK_DIR / "attack_events.ndjson",
    OUTPUT_DIR / "timeline.json",
    OUTPUT_DIR / "timeline.html",
    OUTPUT_DIR / "ioc_report.json",
    OUTPUT_DIR / "correlation_report.json",
    OUTPUT_DIR / "executive_summary.pdf",
    OUTPUT_DIR / "technical_report.pdf",
    OUTPUT_DIR / "mitre_layer.json",
    OUTPUT_DIR / "iocs.stix.json",
]


def _sha256(path: Path) -> str:
    """Compute the SHA-256 hash of a file."""
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def package_evidence(run_label: Optional[str] = None) -> Path:
    """
    Package all forensic artifacts into a timestamped ZIP archive
    with a chain-of-custody manifest.

    Returns the path to the created ZIP file.
    """
    ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    label = run_label or "soc_sim"
    zip_path = OUTPUT_DIR / f"evidence_{label}_{ts}.zip"
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    manifest_lines = [
        f"SOC Investigation Simulation — Evidence Package",
        f"Generated: {datetime.now(timezone.utc).isoformat()}",
        f"Run label: {label}",
        "=" * 70,
        "",
        "FILE INVENTORY & HASH VERIFICATION",
        "-" * 70,
    ]

    # Gather all artifact paths (static list + dynamic PCAP files)
    all_artifacts = list(ARTIFACT_PATHS)
    if PCAP_DIR.exists():
        all_artifacts += list(PCAP_DIR.glob("*.pcap"))

    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as zf:
        for artifact in all_artifacts:
            if not artifact.exists():
                manifest_lines.append(f"MISSING  {artifact.name}")
                continue

            file_hash = _sha256(artifact)
            file_size = artifact.stat().st_size
            collected_at = datetime.now(timezone.utc).isoformat()

            # Archive with a flat structure inside the ZIP
            arcname = artifact.name
            zf.write(artifact, arcname)

            manifest_lines.append(
                f"OK       {arcname:<45} "
                f"SHA256={file_hash[:16]}...  "
                f"SIZE={file_size:,}B  "
                f"COLLECTED={collected_at}"
            )
            logger.info(f"[locker] Added: {arcname} (sha256={file_hash[:16]}...)")

        # Write chain of custody manifest inside the ZIP
        manifest_text = "\n".join(manifest_lines)
        manifest_text += "\n\n" + "=" * 70 + "\n"
        manifest_text += "VERIFICATION INSTRUCTIONS\n"
        manifest_text += "-" * 70 + "\n"
        manifest_text += "To verify file integrity, extract the ZIP and run:\n"
        manifest_text += "  sha256sum <filename>   (Linux/macOS)\n"
        manifest_text += "  Get-FileHash <filename> -Algorithm SHA256   (PowerShell)\n"
        manifest_text += "Compare output against SHA256 values above.\n"

        zf.writestr("chain_of_custody.txt", manifest_text)

    zip_size = zip_path.stat().st_size
    logger.success(
        f"[locker] Evidence package created: {zip_path} ({zip_size:,} bytes)"
    )
    return zip_path
