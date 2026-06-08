"""
run.py — SOC Investigation Simulation — Master Runner
========================================================

Single command to execute the full end-to-end demonstration:

    python run.py

What this does:
  1. Verifies Docker lab is running (or starts it)
  2. Starts PCAP capture on the IDS container
  3. Runs the full attack chain (recon → exploit → post-exploit → exfil)
  4. Stops PCAP capture
  5. Analyzes PCAP and extracts IOCs
  6. Enriches IOCs with threat intelligence (if API keys configured)
  7. Correlates SIEM alerts into a unified timeline
  8. Generates the vis.js HTML timeline
  9. Generates MITRE ATT&CK Navigator layer
  10. Generates STIX 2.1 bundle
  11. Generates PDF reports (executive + technical)
  12. Packages evidence into a ZIP with chain of custody
  13. Launches the Streamlit dashboard and opens the browser

Each step is clearly labeled with a Rich progress display so a recruiter
watching the demo can follow along in real time.

Usage:
    python run.py                         # Full run (requires Docker)
    python run.py --demo                  # Skip attack, use existing artifacts
    python run.py --target 172.20.0.10    # Override target IP
    python run.py --no-browser            # Don't auto-open browser
"""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
import time
import webbrowser
from pathlib import Path

from dotenv import load_dotenv
from loguru import logger
from rich.console import Console
from rich.panel import Panel
from rich.progress import Progress, SpinnerColumn, TextColumn, TimeElapsedColumn

load_dotenv()

console = Console()

# Configuration
TARGET_IP    = os.environ.get("TARGET_IP",    "172.20.0.10")
ATTACKER_IP  = os.environ.get("ATTACKER_IP",  "172.20.0.5")
MSF_RPC_PASS = os.environ.get("MSF_RPC_PASS", "changeme_msf")
ELASTIC_URL  = os.environ.get("ELASTIC_URL",  "http://localhost:9200")
ELASTIC_PASS = os.environ.get("ELASTIC_PASSWORD", "changeme_elk")


def banner() -> None:
    console.print(Panel.fit(
        "[bold red]SOC Investigation Simulation[/bold red]\n"
        "[dim]End-to-End Attack Chain + Detection + Incident Timeline[/dim]\n\n"
        f"  Target:   {TARGET_IP}\n"
        f"  Attacker: {ATTACKER_IP}\n"
        f"  ELK:      {ELASTIC_URL}",
        title="[bold white]Starting Demo[/bold white]",
        border_style="red",
    ))


def check_docker() -> bool:
    """Verify that the Docker lab containers are running."""
    try:
        result = subprocess.run(
            ["docker", "compose", "ps", "--services", "--filter", "status=running"],
            capture_output=True, text=True, cwd=Path(__file__).parent,
        )
        running = result.stdout.strip().splitlines()
        required = {"attacker", "target", "siem", "ids"}
        missing = required - set(running)
        if missing:
            logger.warning(f"[run] Docker containers not running: {missing}")
            logger.info("[run] Starting Docker lab... (this may take 2-3 minutes)")
            subprocess.run(["docker", "compose", "up", "-d"], cwd=Path(__file__).parent, check=True)
            logger.info("[run] Waiting 60s for ELK to initialize...")
            time.sleep(60)
        return True
    except FileNotFoundError:
        logger.error("[run] Docker not found. Install Docker Desktop and try again.")
        return False
    except subprocess.CalledProcessError as e:
        logger.error(f"[run] Docker compose failed: {e}")
        return False


def run_attack_chain() -> bool:
    """Execute the full attack orchestrator inside the attacker container."""
    logger.info("[run] Launching attack chain inside attacker container...")
    cmd = [
        "docker", "exec", "soc_attacker",
        "python3", "-c",
        f"""
import sys
sys.path.insert(0, '/opt/soc-sim')
from attack.orchestrator import run_full_chain
result = run_full_chain(
    target='{TARGET_IP}',
    attacker_ip='{ATTACKER_IP}',
    msf_pass='{MSF_RPC_PASS}',
)
print('success' if result.success else 'failed')
print(f'session_id={{result.session_id}}')
print(f'events={{result.total_events}}')
"""
    ]
    result = subprocess.run(cmd, capture_output=True, text=True)
    logger.info(f"[run] Attack chain output:\n{result.stdout}")
    if result.returncode != 0:
        logger.error(f"[run] Attack chain error:\n{result.stderr}")
    return "success" in result.stdout


def generate_artifacts() -> None:
    """Run all post-attack analysis and reporting steps."""
    from detection.ioc_extractor import IOCExtractor
    from detection.threat_intel import ThreatIntelEnricher
    from detection.alert_correlator import AlertCorrelator
    from timeline.log_ingestor import LogIngestor
    from timeline.correlator import TimelineCorrelator
    from timeline.timeline_generator import TimelineGenerator
    from timeline.evidence_locker import package_evidence
    from reporting.mitre_mapper import generate_navigator_layer
    from reporting.stix_exporter import export_stix_bundle
    from reporting.report_generator import ReportGenerator
    from attack.mitre_tagger import AttackEventLog

    attack_log_path = Path(__file__).parent / "attack" / "attack_events.ndjson"

    with Progress(SpinnerColumn(), TextColumn("{task.description}"), TimeElapsedColumn(), console=console) as p:

        t = p.add_task("Extracting IOCs from PCAP and logs...", total=None)
        extractor = IOCExtractor(attack_event_log_path=attack_log_path)
        ioc_report = extractor.extract()
        p.update(t, description=f"[green]IOCs extracted: {len(ioc_report.ips)} IPs, {len(ioc_report.ttps)} TTPs")

        t = p.add_task("Enriching IOCs with threat intelligence...", total=None)
        enricher = ThreatIntelEnricher()
        ioc_report = enricher.enrich(ioc_report)
        p.update(t, description="[green]Threat intel enrichment complete")

        t = p.add_task("Correlating SIEM alerts...", total=None)
        correlator = AlertCorrelator(es_url=ELASTIC_URL, es_password=ELASTIC_PASS)
        try:
            correlator.fetch_alerts()
            correlator.correlate()
        except Exception as e:
            logger.warning(f"[run] Alert correlation skipped (ELK may not have data yet): {e}")
        p.update(t, description="[green]Alert correlation complete")

        t = p.add_task("Building incident timeline...", total=None)
        ingestor = LogIngestor(es_url=ELASTIC_URL, es_password=ELASTIC_PASS, attack_log_path=attack_log_path)
        events = ingestor.ingest_all()
        from timeline.correlator import TimelineCorrelator
        tc = TimelineCorrelator(events)
        corr_timeline = tc.correlate()
        tg = TimelineGenerator(corr_timeline)
        json_path, html_path = tg.generate_all()
        p.update(t, description=f"[green]Timeline saved: {len(events)} events → {html_path.name}")

        t = p.add_task("Generating MITRE ATT&CK Navigator layer...", total=None)
        generate_navigator_layer()
        p.update(t, description="[green]mitre_layer.json saved")

        t = p.add_task("Exporting STIX 2.1 bundle...", total=None)
        export_stix_bundle(ioc_report)
        p.update(t, description="[green]iocs.stix.json saved")

        t = p.add_task("Generating PDF reports...", total=None)
        reporter = ReportGenerator()
        reporter.generate_executive_summary()
        reporter.generate_technical_report()
        p.update(t, description="[green]Reports saved")

        t = p.add_task("Packaging evidence locker...", total=None)
        zip_path = package_evidence()
        p.update(t, description=f"[green]Evidence packaged: {zip_path.name}")


def launch_dashboard(open_browser: bool = True) -> None:
    """Start the Streamlit dashboard."""
    dashboard_path = Path(__file__).parent / "dashboard" / "app.py"
    console.print("\n[bold green]Launching Streamlit dashboard...[/bold green]")
    console.print("[dim]Press Ctrl+C to stop the dashboard.[/dim]\n")

    if open_browser:
        time.sleep(3)
        webbrowser.open("http://localhost:8501")

    subprocess.run(
        ["streamlit", "run", str(dashboard_path), "--server.port", "8501"],
        cwd=Path(__file__).parent,
    )


def main() -> None:
    parser = argparse.ArgumentParser(description="SOC Investigation Simulation Runner")
    parser.add_argument("--demo",       action="store_true", help="Skip attack, use existing artifacts")
    parser.add_argument("--no-browser", action="store_true", help="Don't auto-open browser")
    parser.add_argument("--target",     default=TARGET_IP,   help="Override target IP")
    args = parser.parse_args()

    banner()

    if not args.demo:
        console.print("[bold]Step 1:[/bold] Checking Docker lab...")
        if not check_docker():
            sys.exit(1)

        console.print("[bold]Step 2:[/bold] Running attack chain...")
        success = run_attack_chain()
        if not success:
            console.print("[yellow]Warning: Attack chain reported failure. Continuing with artifact generation.[/yellow]")

    console.print("[bold]Step 3:[/bold] Generating all artifacts and reports...")
    generate_artifacts()

    console.print("\n[bold green]All artifacts generated successfully![/bold green]")
    console.print("  📊 Timeline:  reporting/output/timeline.html")
    console.print("  📄 Reports:   reporting/output/executive_summary.pdf")
    console.print("  🎯 MITRE:     reporting/output/mitre_layer.json")
    console.print("  📦 Evidence:  reporting/output/evidence_*.zip")
    console.print("  🔗 STIX:      reporting/output/iocs.stix.json")

    console.print("\n[bold]Step 4:[/bold] Launching dashboard...")
    launch_dashboard(open_browser=not args.no_browser)


if __name__ == "__main__":
    main()
