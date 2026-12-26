"""Lets AI editors such as Cursor, VS Code and Claude Code use VulnWise (Model Context Protocol).

The editor starts `vulnwise mcp` and talks to it over standard input and output, one JSON message per line.
Nothing is sent to the internet by VulnWise. The editor's own AI does see the findings it asks for.
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

from . import __version__
from .core.catalog import CATALOG
from .core.fix_prompt import DATA, fix_prompt
from .core.models import LIKELY, SEVERITY_ORDER, ScanResult
from .core.safe import printable

VERSIONS = ("2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05")
MAX_LISTED = 60
TOOLS = [
    {
        "name": "scan_project",
        "description": "Scan the source code of a web app for security problems (SQL injection, XSS, leaked keys, missing login checks, "
                       "open Supabase tables, libraries with known holes and more). Reads Python, JavaScript, TypeScript and PHP. It only "
                       "reads files and never runs the code. Use it after writing or changing code, and before a commit.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Full path of the project folder"},
                "only_likely": {"type": "boolean", "description": "Leave out findings that need a human check. Default: false"},
            },
            "required": ["path"],
        },
        "annotations": {"readOnlyHint": True, "openWorldHint": False},
    },
    {
        "name": "explain_finding",
        "description": "Details of one finding from the last scan: the path of the untrusted data, why it is dangerous and how to fix it.",
        "inputSchema": {"type": "object", "properties": {"id": {"type": "string", "description": "For example F-001"}}, "required": ["id"]},
        "annotations": {"readOnlyHint": True, "openWorldHint": False},
    },
]


class Server:
    def __init__(self):
        self.last: ScanResult | None = None

    def handle(self, message: dict) -> dict | None:
        """Returns the answer, or None when the message needs no answer."""
        number, method, params = message.get("id"), message.get("method"), message.get("params")
        params = params if isinstance(params, dict) else {}
        if number is None:
            return None
        try:
            if method == "initialize":
                wanted = params.get("protocolVersion")
                result = {"protocolVersion": wanted if wanted in VERSIONS else VERSIONS[0], "capabilities": {"tools": {}},
                          "serverInfo": {"name": "vulnwise", "version": __version__}}
            elif method == "ping":
                result = {}
            elif method == "tools/list":
                result = {"tools": TOOLS}
            elif method == "tools/call":
                result = self.call(params.get("name"), params["arguments"] if isinstance(params.get("arguments"), dict) else {})
            else:
                return {"jsonrpc": "2.0", "id": number, "error": {"code": -32601, "message": f"Unknown method: {method}"}}
        except Exception as error:              # the editor should see the reason, and the server must keep running
            result = _text(f"VulnWise could not do this: {type(error).__name__}: {error}", failed=True)
        return {"jsonrpc": "2.0", "id": number, "result": result}

    def call(self, name: str, arguments: dict) -> dict:
        if name == "scan_project":
            return self.scan(Path(str(arguments.get("path", ""))), bool(arguments.get("only_likely")))
        if name == "explain_finding":
            if self.last is None:
                return _text("There is no scan yet. Use scan_project first.", failed=True)
            found = next((f for f in self.last.findings if f.id == arguments.get("id")), None)
            return _text(fix_prompt(found)) if found else _text(f"There is no finding {arguments.get('id')} in the last scan.", failed=True)
        return _text(f"Unknown tool: {name}", failed=True)

    def scan(self, path: Path, only_likely: bool) -> dict:
        from .core.reports import findings_for_report
        from .core.scanner import scan
        if re.match(r"[\\/]{2}(?!wsl)", str(path), re.I):       # Windows would log in to that computer with the user's name
            return _text("Folders on other computers are not scanned. Use a folder on this computer.", failed=True)
        if not path.is_absolute() or not path.exists():
            return _text(f"{path} is not the full path of a folder that exists.", failed=True)
        self.last = scan(path)
        findings = [f for f in findings_for_report(self.last) if not only_likely or f.evidence == LIKELY]
        findings.sort(key=lambda f: (SEVERITY_ORDER[f.severity], f.evidence != LIKELY))
        lines = [f"{len(findings)} problem(s) to look at in {self.last.total_files} code file(s).", DATA]
        lines += [f"{f.id} [{f.severity}, {f.evidence}] {CATALOG[f.vuln_id].title} in {f.file}:{f.line}. {f.message}"
                  for f in findings[:MAX_LISTED]]
        if len(findings) > MAX_LISTED:
            lines.append(f"... and {len(findings) - MAX_LISTED} more.")
        lines += [f"Note: {note}" for note in self.last.notes]
        if findings:
            lines.append("Use explain_finding with an ID for the path of the data and the fix. 'Potential' means that a human should check it.")
        else:
            lines.append("This does not prove that the code is safe. A scanner cannot see every kind of mistake.")
        return _text("\n".join(printable(line) for line in lines))


def _text(text: str, failed=False) -> dict:
    return {"content": [{"type": "text", "text": text}], "isError": failed}


def serve() -> int:
    server = Server()
    for stream in (sys.stdin, sys.stdout):
        stream.reconfigure(encoding="utf-8", newline="\n")
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            message = json.loads(line)
        except (ValueError, RecursionError):
            answer = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "This is not valid JSON."}}
        else:
            answer = server.handle(message) if isinstance(message, dict) else None
        if answer is not None:
            text = json.dumps(answer, ensure_ascii=False)
            print(text.encode("utf-8", "replace").decode("utf-8"), flush=True)       # half a character would stop the server
    return 0
