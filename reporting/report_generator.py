"""
reporting/report_generator.py
==============================
Automated Incident Report Generator

Produces two reports from the run artifacts:
  1. executive_summary.pdf — 1-page non-technical overview
  2. technical_report.pdf  — Full technical report for SOC/IR teams

Both use Jinja2 templates (reporting/templates/) to render Markdown,
which is then converted to HTML and finally PDF via WeasyPrint.

Jinja2 is a templating engine that allows dynamic content injection into
static templates. WeasyPrint converts HTML+CSS to PDF with support for
print-quality formatting, headers/footers, and page numbering.

The reports are the primary deliverable in a real incident response engagement.
Being able to auto-generate polished, structured reports from raw event data
is a key skill for DFIR (Digital Forensics & Incident Response) professionals.
"""

from __future__ import annotations

import json
from pathlib import Path
from datetime import datetime, timezone
from typing import Optional

import markdown
from jinja2 import Environment, FileSystemLoader
from loguru import logger

try:
    from weasyprint import HTML as WeasyHTML
    WEASYPRINT_AVAILABLE = True
except ImportError:
    WEASYPRINT_AVAILABLE = False
    logger.warning("[report] WeasyPrint not installed — PDF output disabled. Install with: pip install weasyprint")

OUTPUT_DIR = Path(__file__).parent / "output"
TEMPLATE_DIR = Path(__file__).parent / "templates"
OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

IOC_REPORT_PATH    = OUTPUT_DIR / "ioc_report.json"
TIMELINE_JSON_PATH = OUTPUT_DIR / "timeline.json"
CORRELATION_PATH   = OUTPUT_DIR / "correlation_report.json"


class ReportGenerator:

    def __init__(self):
        self.env = Environment(loader=FileSystemLoader(str(TEMPLATE_DIR)))
        self._context = self._build_context()

    def generate_executive_summary(self) -> Path:
        """Render and save the executive summary PDF."""
        md_path = OUTPUT_DIR / "executive_summary.md"
        pdf_path = OUTPUT_DIR / "executive_summary.pdf"

        template = self.env.get_template("executive_summary.md.j2")
        md_content = template.render(**self._context)
        md_path.write_text(md_content)

        self._md_to_pdf(md_path, pdf_path)
        logger.success(f"[report] Executive summary saved: {pdf_path}")
        return pdf_path

    def generate_technical_report(self) -> Path:
        """Render and save the full technical report PDF."""
        md_path = OUTPUT_DIR / "technical_report.md"
        pdf_path = OUTPUT_DIR / "technical_report.pdf"

        template = self.env.get_template("technical_report.md.j2")
        md_content = template.render(**self._context)
        md_path.write_text(md_content)

        self._md_to_pdf(md_path, pdf_path)
        logger.success(f"[report] Technical report saved: {pdf_path}")
        return pdf_path

    def _md_to_pdf(self, md_path: Path, pdf_path: Path) -> None:
        """Convert a Markdown file to PDF via HTML intermediate."""
        md_text = md_path.read_text()
        html_body = markdown.markdown(md_text, extensions=["tables", "fenced_code", "toc"])

        full_html = f"""<!DOCTYPE html>
<html>
<head>
<meta charset="utf-8">
<style>
  body {{ font-family: 'DejaVu Sans', sans-serif; font-size: 11pt; line-height: 1.6;
          max-width: 900px; margin: 40px auto; color: #333; }}
  h1 {{ color: #c0392b; border-bottom: 2px solid #c0392b; padding-bottom: 6px; }}
  h2 {{ color: #2c3e50; border-bottom: 1px solid #bdc3c7; padding-bottom: 4px; }}
  h3 {{ color: #34495e; }}
  table {{ border-collapse: collapse; width: 100%; margin: 16px 0; }}
  th, td {{ border: 1px solid #ccc; padding: 8px 12px; text-align: left; }}
  th {{ background: #2c3e50; color: white; }}
  tr:nth-child(even) {{ background: #f8f9fa; }}
  code {{ background: #f4f4f4; padding: 2px 6px; border-radius: 3px; font-size: 10pt; }}
  pre {{ background: #1e1e1e; color: #d4d4d4; padding: 16px; border-radius: 6px;
         overflow-x: auto; font-size: 9.5pt; }}
  .severity-critical {{ color: #c0392b; font-weight: bold; }}
  .severity-high {{ color: #e67e22; font-weight: bold; }}
  @page {{ margin: 2cm; @bottom-center {{ content: "Page " counter(page) " of " counter(pages); }} }}
</style>
</head>
<body>{html_body}</body>
</html>"""

        if WEASYPRINT_AVAILABLE:
            WeasyHTML(string=full_html).write_pdf(str(pdf_path))
        else:
            # Fallback: save as HTML when WeasyPrint is unavailable
            html_path = pdf_path.with_suffix(".html")
            html_path.write_text(full_html)
            logger.warning(f"[report] Saved as HTML (WeasyPrint unavailable): {html_path}")

    def _build_context(self) -> dict:
        """Load all report data sources into a Jinja2 context dict."""
        ctx = {
            "generated_at":  datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
            "iocs":          {},
            "timeline":      {},
            "correlation":   [],
        }

        if IOC_REPORT_PATH.exists():
            ctx["iocs"] = json.loads(IOC_REPORT_PATH.read_text())

        if TIMELINE_JSON_PATH.exists():
            ctx["timeline"] = json.loads(TIMELINE_JSON_PATH.read_text())

        if CORRELATION_PATH.exists():
            ctx["correlation"] = json.loads(CORRELATION_PATH.read_text())

        # Convenience helpers for templates
        ctx["attacker_ip"]   = ctx["timeline"].get("meta", {}).get("attacker_ip", "Unknown")
        ctx["target_ip"]     = ctx["timeline"].get("meta", {}).get("target_ip", "Unknown")
        ctx["attack_duration_s"] = ctx["timeline"].get("meta", {}).get("attack_duration_s", 0)
        ctx["techniques"]    = ctx["timeline"].get("meta", {}).get("techniques", [])
        ctx["phases"]        = ctx["timeline"].get("meta", {}).get("phases", [])
        ctx["phase_windows"] = ctx["timeline"].get("phase_windows", [])
        ctx["attacker_ips"]  = [i for i in ctx["iocs"].get("ips", []) if i.get("role") == "attacker"]
        ctx["ttps"]          = ctx["iocs"].get("ttps", [])

        return ctx
