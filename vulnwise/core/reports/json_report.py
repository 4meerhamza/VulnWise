from __future__ import annotations

import json

from ... import __version__
from ..catalog import CATALOG, advice
from ..models import Finding, ScanResult


def render(result: ScanResult, findings: list[Finding]) -> str:
    return json.dumps({
        "tool": {"name": "VulnWise", "version": __version__},
        "project": result.name,
        "started": result.started,
        "seconds": result.seconds,
        "files": result.files_scanned,
        "engines": result.engines,
        "notes": result.notes,
        "findings": [{
            "id": f.id, "type": f.vuln_id, "title": CATALOG[f.vuln_id].title, "cwe": CATALOG[f.vuln_id].cwe,
            "severity": f.severity, "evidence": f.evidence, "status": f.status, "language": f.language,
            "file": f.file, "line": f.line, "code": f.code_line, "message": f.message, "engines": f.engines,
            "protections": f.protections,
            "path": [{"file": s.file, "line": s.line, "code": s.code, "label": s.label} for s in f.steps],
            "path_reconstructed": f.path_reconstructed,
            "fix": advice(f)[0], "example": advice(f)[1], "fingerprint": f.fingerprint, "ai": f.ai,
        } for f in findings],
    }, indent=2, ensure_ascii=False)
