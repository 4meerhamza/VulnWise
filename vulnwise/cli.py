"""The `vulnwise` command. It uses the same scanner as the desktop app.

    vulnwise scan my-project              show the problems
    vulnwise scan . -o report.html        save a report (.html, .md, .json or .sarif)
    vulnwise hook install                 check the project before every `git push`
    vulnwise mcp                          let Cursor, VS Code or Claude Code use VulnWise
    vulnwise gui                          open the desktop app
"""

from __future__ import annotations

import argparse
import os
import stat
import subprocess
import sys
from pathlib import Path

from . import __version__

LEVELS = {"high": 0, "medium": 1, "low": 2}
HOOK_MARK = "# Added by VulnWise"
HOOK = f"""#!/bin/sh
{HOOK_MARK}: checks the project before every push. Skip it once with: git push --no-verify
{{command}} scan . --fail-on {{level}} --quiet
code=$?
if [ $code -eq 1 ]; then
  echo ""
  echo "VulnWise stopped this push. Fix the problems above, or push anyway with: git push --no-verify"
  exit 1
fi
exit 0
"""


def main(arguments: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="vulnwise", description="Finds security problems in web app code.")
    parser.add_argument("--version", action="version", version=f"VulnWise {__version__}")
    commands = parser.add_subparsers(dest="command", metavar="command")

    scan = commands.add_parser("scan", help="scan a folder, a file or a ZIP")
    scan.add_argument("path", nargs="?", default=".", help="what to scan (default: this folder)")
    scan.add_argument("-o", "--output", action="append", default=[], metavar="FILE",
                      help="save a report: .html, .md, .json or .sarif (can be used more than once)")
    scan.add_argument("--fail-on", choices=[*LEVELS, "never"], default="high",
                      help="exit with code 1 when a problem of this severity or higher is found (default: high)")
    scan.add_argument("--strict", action="store_true", help="also fail on problems with the evidence 'Potential'")
    scan.add_argument("--no-libraries", action="store_true", help="do not check the libraries")
    scan.add_argument("--semgrep", action="store_true", help="also ask Semgrep, when it is installed")
    scan.add_argument("--quiet", action="store_true", help="show only the problems that matter for --fail-on")

    hook = commands.add_parser("hook", help="check the project before every git push")
    hook.add_argument("action", choices=["install", "remove"])
    hook.add_argument("path", nargs="?", default=".")
    hook.add_argument("--fail-on", choices=list(LEVELS), default="high")

    commands.add_parser("mcp", help="run as an MCP server for AI editors")
    commands.add_parser("gui", help="open the desktop app")

    options = parser.parse_args(arguments)
    for stream in (sys.stdout, sys.stderr):      # old Windows consoles cannot show every letter: show ? instead of stopping
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")
    if options.command == "scan":
        try:
            return run_scan(options)
        except BrokenPipeError:                  # for example: vulnwise scan . | head
            os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
            return 1
    if options.command == "hook":
        return run_hook(options)
    if options.command == "mcp":
        from .mcp_server import serve
        return serve()
    if options.command == "gui":
        try:
            from .app import main as start
            return start()
        except ModuleNotFoundError as error:
            if (error.name or "").startswith("PySide6"):
                return _error('The desktop app needs one more package. Run this in the VulnWise folder: pip install -e ".[app]"')
            raise
    parser.print_help()
    return 0


# --- vulnwise scan ----------------------------------------------------------------------------
def run_scan(options) -> int:
    from .core.collector import UnsafeArchive
    from .core.models import LIKELY, SEVERITY_ORDER
    from .core.reports import FORMATS, findings_for_report, save_report
    from .core.scanner import ScanOptions, scan

    for name in options.output:
        if Path(name).suffix.lower() not in [suffix for suffix, _ in FORMATS.values()]:
            return _error(f"{name}: a report must end with .html, .md, .json or .sarif")
    show = _progress if sys.stderr.isatty() and not options.quiet else lambda percent, text: None
    try:
        result = scan(Path(options.path), ScanOptions(use_semgrep=options.semgrep, check_libraries=not options.no_libraries), show)
    except (OSError, UnsafeArchive) as error:
        return _error(str(error))
    if show is _progress:
        print("\r\x1b[K", end="", file=sys.stderr)
    findings = findings_for_report(result)
    limit = LEVELS.get(options.fail_on, -1)
    serious = [f for f in findings if SEVERITY_ORDER[f.severity] <= limit and (options.strict or f.evidence == LIKELY)]
    for finding in serious if options.quiet else findings:
        _print_finding(finding)
    if not options.quiet:
        for note in result.notes:
            print(f"Note: {note}")
    files = ", ".join(f"{count} {language}" for language, count in result.files_scanned.items()) or "no code"
    print(f"{len(findings)} problem(s) to look at in {files} file(s), {max(0.1, result.seconds):.1f} seconds."
          + (f" {len(serious)} of them count for --fail-on {options.fail_on}." if serious else ""))
    if not findings:
        print("This does not prove that the code is safe. A scanner cannot see every kind of mistake.")
    for name in options.output:
        try:
            save_report(result, Path(name))
        except OSError as error:
            return _error(f"Could not save {name}: {error.strerror}")
        print(f"Saved {name}")
    return 1 if serious else 0


def _color(text: str, code: str) -> str:
    return f"\x1b[{code}m{text}\x1b[0m" if sys.stdout.isatty() and not os.environ.get("NO_COLOR") else text


def _print_finding(f) -> None:
    from .core.catalog import CATALOG, advice
    severity = _color(f.severity, {"High": "1;31", "Medium": "1;33", "Low": "1"}[f.severity])
    print(f"{severity}  {_color(CATALOG[f.vuln_id].title, '1')}  {f.file}:{f.line}  ({f.evidence})")
    print(f"      {f.message}")
    if len(f.steps) > 1:
        for step in f.steps:
            print(f"        {step.file}:{step.line}  {step.code[:100]}")
    print(f"      Fix: {advice(f)[0]}\n")


def _progress(percent: int, text: str) -> None:
    print(f"\r\x1b[K{percent:>3}%  {text}", end="", file=sys.stderr, flush=True)


def _error(text: str) -> int:
    print(f"vulnwise: {text}", file=sys.stderr)
    return 2


# --- vulnwise hook -------------------------------------------------------------------------------
def run_hook(options) -> int:
    try:
        done = subprocess.run(["git", "-C", options.path, "rev-parse", "--git-path", "hooks"], capture_output=True,
                              encoding="utf-8", errors="replace")
    except OSError:
        return _error("Git is not installed.")
    if done.returncode:
        return _error(f"{Path(options.path).resolve()} is not a Git project. Run `git init` first.")
    folder = Path(options.path) / done.stdout.strip()
    file = folder / "pre-push"
    ours = file.exists() and HOOK_MARK in file.read_text(encoding="utf-8", errors="replace")
    if options.action == "remove":
        if not ours:
            return _error("There is no VulnWise check in this project.")
        file.unlink()
        print("Removed the check before every push.")
        return 0
    if file.exists() and not ours:
        return _error(f"{file} already exists and was not made by VulnWise. Add this line to it yourself: "
                      f"vulnwise scan . --fail-on {options.fail_on} --quiet")
    folder.mkdir(parents=True, exist_ok=True)
    file.write_text(HOOK.format(command=_own_command(), level=options.fail_on), encoding="utf-8", newline="\n")
    file.chmod(file.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    print(f"Done. VulnWise now checks this project before every `git push` and stops it when a {options.fail_on} problem is found.")
    return 0


def _own_command() -> str:
    """How the check before a push starts VulnWise. `python -m vulnwise` would first look for modules inside the project,
    so a file such as json.py in it would be run. This way only installed code is used."""
    program = '"' + sys.executable.replace("\\", "/") + '"'
    if getattr(sys, "frozen", False):
        return program
    return program + ' -c "import sys; sys.path[:] = [p for p in sys.path if p]; from vulnwise.cli import main; sys.exit(main())"'


if __name__ == "__main__":
    sys.exit(main())
