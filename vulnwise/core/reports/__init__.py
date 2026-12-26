"""Saves a scan as Markdown, HTML, JSON or SARIF."""

from __future__ import annotations

from pathlib import Path

from ..models import DISMISSED, LIKELY_FALSE, Finding, ScanResult
from . import html_report, json_report, markdown_report, sarif_report

FORMATS = {
    "HTML report (*.html)": (".html", html_report.render),
    "Markdown report (*.md)": (".md", markdown_report.render),
    "JSON data (*.json)": (".json", json_report.render),
    "SARIF for GitHub (*.sarif)": (".sarif", sarif_report.render),
}


def findings_for_report(result: ScanResult) -> list[Finding]:
    """Dismissed findings and those that are probably safe are left out of reports."""
    return [f for f in result.findings if f.status != DISMISSED and f.evidence != LIKELY_FALSE]


def save_report(result: ScanResult, path: Path) -> None:
    for suffix, render in FORMATS.values():
        if path.suffix.lower() == suffix:
            path.write_text(render(result, findings_for_report(result)), encoding="utf-8", errors="replace")
            return
    raise ValueError(f"Unknown report type: {path.suffix}")
