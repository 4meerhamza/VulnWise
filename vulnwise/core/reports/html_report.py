"""One HTML file without scripts. Open it in a browser, or print it to PDF."""

from __future__ import annotations

import re
from html import escape as escape_html

from ... import __version__
from ..catalog import CATALOG, advice
from ..models import Finding, ScanResult
from ..safe import printable
from .markdown_report import OPINION

STYLE = """
:root{--ink:#16282e;--soft:#53676e;--line:#d3dcdf;--page:#eef2f3;--box:#fff;--main:#0f5c66;--dye:#b01670;--code:#f5f8f8;
--high:#b3261e;--medium:#8a5a00;--low:#3f6212}
@media (prefers-color-scheme:dark){:root{--ink:#e3ecee;--soft:#9fb2b8;--line:#2f4148;--page:#10191c;--box:#172327;
--main:#6fc3cc;--dye:#ff7cc0;--code:#111c1f;--high:#ff8a80;--medium:#f0b849;--low:#a5cf6b}}
*{box-sizing:border-box}body{margin:0;background:var(--page);color:var(--ink);font:16px/1.55 system-ui,"Segoe UI",sans-serif}
main{max-width:860px;margin:0 auto;padding:32px 20px 64px}h1{font-size:28px;line-height:1.2;margin:0 0 6px}
h2{font-size:20px;margin:0}h3{font-size:15px;margin:20px 0 4px;color:var(--main)}p{margin:6px 0}.soft{color:var(--soft)}
a{color:var(--main)}table{width:100%;border-collapse:collapse;margin:20px 0}th,td{text-align:left;padding:8px 10px 8px 0;
border-bottom:1px solid var(--line);vertical-align:top}th{color:var(--soft);font-weight:500}
article{background:var(--box);border:1px solid var(--line);border-radius:6px;padding:20px 22px;margin:22px 0;break-inside:avoid-page}
pre,code{font-family:ui-monospace,Consolas,Menlo,monospace;font-size:13px}td code{overflow-wrap:anywhere}
pre{background:var(--code);border:1px solid var(--line);border-radius:4px;padding:10px 12px;overflow-x:auto;margin:10px 0}
pre b{color:var(--dye);font-weight:600}.High{color:var(--high);font-weight:600}.Medium{color:var(--medium);font-weight:600}
.Low{color:var(--low);font-weight:600}ol.path{list-style:none;margin:10px 0;padding:0 0 0 18px;border-left:3px solid var(--dye)}
ol.path li{margin:8px 0}ol.path li>code:last-child{color:var(--soft)}
@media print{body{background:#fff}article{border-color:#bbb}}
"""


def escape(text: str) -> str:
    return "\n".join(escape_html(printable(line)) for line in text.split("\n"))


def _text(text: str) -> str:
    """Escaped text in which `names between backticks` are shown as code."""
    return re.sub(r"`([^`]+)`", r"<code>\1</code>", escape(text))


def render(result: ScanResult, findings: list[Finding]) -> str:
    files = ", ".join(f"{count} {language}" for language, count in result.files_scanned.items()) or "no"
    count = len(findings)
    headline = "No problems found" if not count else f"{count} problem{'s' if count != 1 else ''} to look at"
    body = [f"<h1>{escape(result.name)}: {headline.lower()}</h1>",
            f"<p class=soft>Scanned {escape(result.started.replace('T', ' '))}. {escape(files)} files. "
            f"{escape(', '.join(result.engines))}. VulnWise {__version__}.</p>"]
    body += [f"<p>{escape(note)}</p>" for note in result.notes]
    if findings:
        rows = "".join(
            f"<tr><td><a href='#{f.id}'>{f.id}</a></td><td>{escape(CATALOG[f.vuln_id].title)}</td>"
            f"<td class={f.severity}>{f.severity}</td><td>{escape(f.evidence)}</td>"
            f"<td><code>{escape(f.file)}:{f.line}</code></td></tr>" for f in findings)
        body.append("<table><thead><tr><th>ID<th>Problem<th>Severity<th>Evidence<th>Place</thead>"
                    f"<tbody>{rows}</tbody></table>")
        body += [_finding(f) for f in findings]
    else:
        body.append("<p>This does not prove that the code is safe. A scanner cannot see every kind of mistake, such as "
                    "wrong permissions or errors in the logic.</p>")
    return ("<!DOCTYPE html><html lang=en><head><meta charset=utf-8>"
            "<meta name=viewport content='width=device-width,initial-scale=1'>"
            "<meta http-equiv=Content-Security-Policy content=\"default-src 'none'; style-src 'unsafe-inline'\">"
            f"<title>Security report: {escape(result.name)}</title><style>{STYLE}</style></head>"
            f"<body><main>{''.join(body)}</main></body></html>")


def _finding(f: Finding) -> str:
    kind = CATALOG[f.vuln_id]
    lines = []
    for number, text in f.context:
        line = f"{number:>5}  {escape(text)}"
        lines.append(f"<b>{line}</b>" if number == f.line else line)
    out = [f"<article id={f.id}><h2>{f.id}: {escape(kind.title)}</h2>",
           f"<p class=soft><span class={f.severity}>{f.severity}</span> severity. Evidence: {escape(f.evidence)}. "
           f"{kind.cwe}. <code>{escape(f.file)}</code>, line {f.line}."
           + (f" Reviewed: {f.status}." if f.status != "Unreviewed" else "") + "</p>",
           f"<p>{_text(f.message)}</p>", "<pre>" + "\n".join(lines) + "</pre>"]
    if f.protections:
        out.append(f"<p>Checks on the way: {_text('; '.join(f.protections))}.</p>")
    if len(f.steps) > 1:
        title = "Path of the data" + (" (rebuilt from variable names)" if f.path_reconstructed else "")
        steps = "".join(f"<li>{_text(s.label)}<br><code>{escape(s.file)}:{s.line}&nbsp; "
                        f"{escape(s.code)}</code></li>" for s in f.steps)
        out.append(f"<h3>{title}</h3><ol class=path>{steps}</ol>")
    fix, example = advice(f)
    out.append(f"<h3>Why it matters</h3><p>{escape(kind.why)}</p><h3>How to fix it</h3><p>{escape(fix)}</p>")
    if example:
        out.append(f"<pre>{escape(example)}</pre>")
    if f.ai:
        out.append(f"<h3>AI explanation</h3><p class=soft>From {escape(f.ai.get('model', 'AI'))}. It can be wrong.</p>"
                   f"<p>{escape(f.ai['explanation'])}</p>")
        if f.ai.get("attack"):
            out.append(f"<p>Example of misuse: {escape(f.ai['attack'])}</p>")
        if f.ai.get("fix"):
            out.append(f"<p>Suggested fix: {escape(f.ai['fix'])}</p>")
        if f.ai.get("fixed_code"):
            out.append(f"<pre>{escape(f.ai['fixed_code'])}</pre>")
        out.append(f"<p>AI opinion: {OPINION[f.ai['opinion']]}. {escape(f.ai.get('reason', ''))}</p>")
    return "".join(out) + "</article>"
