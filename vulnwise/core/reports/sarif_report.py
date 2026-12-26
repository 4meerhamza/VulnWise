"""SARIF 2.1.0, the format that GitHub code scanning can display."""

from __future__ import annotations

import json
from urllib.parse import quote

from ... import __version__
from ..catalog import CATALOG
from ..models import Finding, ScanResult

LEVEL = {"High": "error", "Medium": "warning", "Low": "note"}
SCORE = {"High": "8.0", "Medium": "5.0", "Low": "3.0"}      # GitHub sorts by this number


def _place(file: str, line: int) -> dict:
    return {"physicalLocation": {"artifactLocation": {"uri": quote(file, errors="replace")}, "region": {"startLine": line}}}


def render(result: ScanResult, findings: list[Finding]) -> str:
    used = sorted({f.vuln_id for f in findings})
    rules = [{
        "id": f"vulnwise/{v}", "name": CATALOG[v].title,
        "shortDescription": {"text": CATALOG[v].title}, "fullDescription": {"text": CATALOG[v].why},
        "help": {"text": CATALOG[v].fix},
        "properties": {"tags": ["security", f"external/cwe/{CATALOG[v].cwe.lower()}"],
                       "security-severity": SCORE[CATALOG[v].severity]},
    } for v in used]
    results = []
    for f in findings:
        item = {
            "ruleId": f"vulnwise/{f.vuln_id}", "ruleIndex": used.index(f.vuln_id), "level": LEVEL[f.severity],
            "message": {"text": f"{f.message} Evidence: {f.evidence}."}, "locations": [_place(f.file, f.line)],
            "partialFingerprints": {"vulnwise/v2": f.fingerprint},
        }
        if len(f.steps) > 1:
            item["codeFlows"] = [{"threadFlows": [{"locations": [
                {"location": {**_place(s.file, s.line), "message": {"text": s.label}}} for s in f.steps]}]}]
        results.append(item)
    return json.dumps({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": "VulnWise", "version": __version__, "rules": rules}},
                  "results": results}],
    }, indent=2, ensure_ascii=False)
