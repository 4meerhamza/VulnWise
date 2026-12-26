from __future__ import annotations

from ... import __version__
from ..catalog import CATALOG, advice
from ..models import Finding, ScanResult
from ..safe import printable

FENCE = {"Python": "python", "JavaScript": "javascript", "PHP": "php"}
OPINION = {"true_positive": "probably a real problem", "false_positive": "probably a false alarm", "unsure": "not sure"}


def _plain(text: str) -> str:
    """Text from the scanned code must not become links or HTML in the report."""
    return printable(text).replace("&", "&amp;").replace("<", "&lt;").replace("[", "\\[").replace("|", "\\|").replace("\n", " ")


def _code(text: str) -> str:
    """A file name between backticks. A name can hold backticks itself, so there must be more of them outside."""
    text = printable(text).replace("\n", " ").replace("|", "\\|")
    ticks = "`"
    while ticks in text:
        ticks += "`"
    space = " " if text.startswith("`") or text.endswith("`") else ""
    return f"{ticks}{space}{text}{space}{ticks}"


def _block(text: str, language: str = "") -> str:
    text = "\n".join(printable(line) for line in text.split("\n"))
    fence = "```"
    while fence in text:
        fence += "`"
    return f"{fence}{language}\n{text}\n{fence}"


def render(result: ScanResult, findings: list[Finding]) -> str:
    files = ", ".join(f"{count} {language}" for language, count in result.files_scanned.items()) or "none"
    out = [
        f"# Security report: {_plain(result.name)}", "",
        f"- Scanned: {result.started.replace('T', ' ')}",
        f"- Files: {files}",
        f"- Engines: {', '.join(result.engines)}",
        f"- Problems to look at: {len(findings)}",
        f"- VulnWise {__version__}", "",
    ]
    if result.notes:
        out += ["## Notes about this scan", ""] + [f"- {_plain(n)}" for n in result.notes] + [""]
    if not findings:
        out += ["No problems were found. This does not prove that the code is safe: a scanner cannot see every "
                "kind of mistake, such as wrong permissions or errors in the logic.", ""]
        return "\n".join(out)
    out += ["## Overview", "", "| ID | Problem | Severity | Evidence | Place |", "| --- | --- | --- | --- | --- |"]
    out += [f"| {f.id} | {CATALOG[f.vuln_id].title} | {f.severity} | {f.evidence} | {_code(f'{f.file}:{f.line}')} |"
            for f in findings]
    out += [""]
    for f in findings:
        out += _finding(f)
    return "\n".join(out)


def _finding(f: Finding) -> list[str]:
    kind = CATALOG[f.vuln_id]
    fix, example = advice(f)
    status = f" | Reviewed: {f.status}" if f.status != "Unreviewed" else ""
    code = "\n".join(f"{number:>5} {'>' if number == f.line else ' '} {text}" for number, text in f.context)
    out = [f"## {f.id}: {kind.title} ({kind.cwe})", "",
           f"Severity: **{f.severity}** | Evidence: **{f.evidence}**{status}", "",
           f"Place: {_code(f.file)}, line {f.line}. Found by: {', '.join(f.engines)}", "",
           _plain(f.message), "", _block(code), ""]
    if f.protections:
        out += ["Checks on the way: " + _plain("; ".join(f.protections)) + ".", ""]
    if len(f.steps) > 1:
        title = "Path of the data (rebuilt from variable names):" if f.path_reconstructed else "Path of the data:"
        out += [title, ""] + [f"{n}. {_code(f'{s.file}:{s.line}')} {_plain(s.label)}" for n, s in enumerate(f.steps, 1)] + [""]
    out += [f"**Why it matters.** {kind.why}", "", f"**How to fix it.** {fix}", ""]
    if example:
        out += ["Example:", "", _block(example, FENCE.get(f.language, "")), ""]
    if f.ai:
        out += [f"**AI explanation** ({_plain(f.ai.get('model', 'AI'))}; can be wrong)", "",
                _plain(f.ai["explanation"]), ""]
        if f.ai.get("attack"):
            out += ["Example of misuse: " + _plain(f.ai["attack"]), ""]
        if f.ai.get("fix"):
            out += ["Suggested fix: " + _plain(f.ai["fix"]), ""]
        if f.ai.get("fixed_code"):
            out += [_block(f.ai["fixed_code"], FENCE.get(f.language, "")), ""]
        out += [f"AI opinion: {OPINION[f.ai['opinion']]}. {_plain(f.ai.get('reason', ''))}", ""]
    return out
