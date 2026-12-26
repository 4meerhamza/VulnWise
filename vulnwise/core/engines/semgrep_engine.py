"""Runs Semgrep with VulnWise's own rules and reads its results.

Safety: Semgrep gets a private copy of only the files that were collected. The
scanned project therefore cannot change how Semgrep behaves (for example with
its own .semgrepignore file), and nothing in the project is run.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from ..collector import SourceFile
from ..models import LIKELY, POTENTIAL, Step
from ..paths import resource_dir
from ..safe import find_program

RULES = {"Python": "python.yaml", "JavaScript": "javascript.yaml", "PHP": "php.yaml"}
TIMEOUT_SECONDS = 600


class SemgrepError(Exception):
    pass


class Cancelled(Exception):
    pass


def find_semgrep() -> str | None:
    """Look next to our own Python first, then in the folders of PATH. Never in the current folder, which may be the scanned project."""
    name = "semgrep.exe" if os.name == "nt" else "semgrep"
    if not getattr(sys, "frozen", False):
        beside = Path(sys.executable).parent / name
        if beside.exists():
            return str(beside)
    return find_program("semgrep")


def _environment(program: str) -> dict:
    env = dict(os.environ)
    env.update(PYTHONUTF8="1", SEMGREP_SEND_METRICS="off", SEMGREP_ENABLE_VERSION_CHECK="0",
               NoDefaultCurrentDirectoryInExePath="1")        # Windows: Semgrep must not start programs from the current folder
    env["PATH"] = str(Path(program).parent) + os.pathsep + env.get("PATH", "")
    if getattr(sys, "frozen", False):          # do not pass PyInstaller's own libraries on
        for key in ("LD_LIBRARY_PATH", "PYTHONHOME", "PYTHONPATH"):
            original = env.pop(key + "_ORIG", None)
            env.pop(key, None)
            if original:
                env[key] = original
    return env


def _no_window() -> dict:
    return {"creationflags": subprocess.CREATE_NO_WINDOW} if os.name == "nt" else {}


def semgrep_version() -> str | None:
    program = find_semgrep()
    if not program:
        return None
    try:
        done = subprocess.run([program, "--version", "--disable-version-check"], capture_output=True, encoding="utf-8", errors="replace",
                              timeout=60, env=_environment(program), **_no_window())
    except (OSError, subprocess.TimeoutExpired):
        return None
    match = re.search(r"\d+\.\d+\.\d+", done.stdout)
    return match.group(0) if done.returncode == 0 and match else None


def run_semgrep(files: list[SourceFile], should_stop=lambda: False) -> tuple[list[dict], list[str]]:
    """Returns (results, notes). Each result has vuln, file, line, evidence, message, severity."""
    program = find_semgrep()
    if not program:
        raise SemgrepError("Semgrep is not installed.")
    languages = {f.language for f in files}
    with tempfile.TemporaryDirectory(prefix="vulnwise-semgrep-", ignore_cleanup_errors=True) as folder:
        work = Path(folder) / "code"
        work.mkdir()
        for source in files:
            copy = work / source.rel
            copy.parent.mkdir(parents=True, exist_ok=True)
            copy.write_text(source.text, encoding="utf-8", errors="replace")
        (work / ".semgrepignore").write_text("", encoding="utf-8")   # replaces Semgrep's default skip list

        command = [program, "scan", "--json", "--metrics=off", "--disable-version-check", "--no-git-ignore",
                   "--quiet", "--disable-nosem", "--timeout", "20", "--max-target-bytes", "2000000",
                   "--output", str(Path(folder) / "out.json")]
        for language in sorted(languages & set(RULES)):
            command += ["--config", str(resource_dir() / "rules" / RULES[language])]
        command.append(".")

        with open(Path(folder) / "log.txt", "w+b") as log:
            process = subprocess.Popen(command, cwd=work, stdout=log, stderr=log, stdin=subprocess.DEVNULL,
                                       env=_environment(program), **_no_window())
            started = time.monotonic()
            while process.poll() is None:
                if should_stop() or time.monotonic() - started > TIMEOUT_SECONDS:
                    process.kill()
                    process.wait()
                    if should_stop():
                        raise Cancelled
                    raise SemgrepError("Semgrep took longer than 10 minutes and was stopped.")
                time.sleep(0.1)
            log.seek(0)
            output = log.read().decode("utf-8", "replace")
        try:
            data = json.loads((Path(folder) / "out.json").read_text(encoding="utf-8"))
        except (OSError, ValueError) as error:
            lines = [line.strip() for line in output.splitlines() if line.strip()]
            reason = next((line for line in lines if "error" in line.lower()), lines[-1] if lines else "no message")
            raise SemgrepError(f"Semgrep did not finish ({reason[:200]}).") from error

    notes, unreadable = [], set()
    for problem in data.get("errors", []):
        if problem.get("path"):
            unreadable.add(problem["path"].replace("\\", "/").removeprefix("./"))
        elif problem.get("level") == "error":
            notes.append("Semgrep reported: " + str(problem.get("message", "unknown error")).splitlines()[0][:200])
    if unreadable:
        shown = ", ".join(sorted(unreadable)[:3]) + (" and others" if len(unreadable) > 3 else "")
        notes.append(f"Semgrep could read only part of {len(unreadable)} file(s): {shown}.")

    results = []
    for item in data.get("results", []):
        extra = item["extra"]
        meta = extra.get("metadata", {})
        results.append({
            "vuln": meta["vuln"], "severity": meta.get("severity"),
            "file": item["path"].replace("\\", "/").removeprefix("./"),
            "line": item["start"]["line"],
            "evidence": LIKELY if meta.get("evidence") == LIKELY else POTENTIAL,
            "message": " ".join(extra.get("message", "").split()),
        })
    return results, notes


# --- Rebuilding the path for JavaScript and PHP -------------------------------------
# The free version of Semgrep confirms that data flows from a source to a sink inside
# one function, but it does not say through which variables. We look for them ourselves.
SOURCE_PATTERNS = {
    "JavaScript": re.compile(
        r"\b(?:req|request|ctx\.request)\.(?:query|body|params|cookies|headers|get|originalUrl)\b[\w.\[\]'\"]*"
        r"|\b(?:window\.)?location(?:\.(?:hash|search|href))?\b|\bdocument\.(?:URL|referrer)\b"),
    "PHP": re.compile(r"\$_(?:GET|POST|REQUEST|COOKIE|SERVER)(?:\[[^\]]*\])?"
                      r"|\$request->\w+\([^)]*\)|\brequest\([^)]*\)"),
}
NAME = {"JavaScript": re.compile(r"[A-Za-z_$][\w$]*"), "PHP": re.compile(r"\$[A-Za-z_]\w*")}
FUNCTION_START = {
    "JavaScript": re.compile(r"\bfunction\b|=>\s*\{?\s*$|=>\s*\{"),
    "PHP": re.compile(r"\bfunction\b"),
}


def rebuild_path(source: SourceFile, line: int, sink_label: str) -> list[Step]:
    language, lines = source.language, source.short_lines
    pattern = SOURCE_PATTERNS.get(language)
    if pattern is None or not 0 < line <= len(lines):
        return []
    text = lines[line - 1]
    end = line
    while end < len(lines) and end - line < 6 and text.count("(") > text.count(")"):
        text += " " + lines[end].strip()          # the call may continue on the next lines
        end += 1
    final = Step(source.rel, line, lines[line - 1].strip()[:200], sink_label)

    direct = pattern.search(text)
    if direct:
        return [Step(source.rel, line, final.code, f"Untrusted data enters: {direct.group(0)}. {sink_label}")]
    wanted = set(NAME[language].findall(text))
    steps: list[Step] = []
    for number in range(line - 1, max(0, line - 200), -1):
        current = lines[number - 1]
        found = _assignment(current, wanted, language)
        if found:
            variable, value = found
            entered = pattern.search(value)
            code = current.strip()[:200]
            if entered:
                steps.append(Step(source.rel, number, code, f"Untrusted data enters: {entered.group(0)}"))
                return list(reversed(steps)) + [final]
            steps.append(Step(source.rel, number, code, f"Stored in `{variable}`"))
            wanted |= set(NAME[language].findall(value))
        elif FUNCTION_START[language].search(current) and steps:
            break
    return []


def _assignment(line: str, wanted: set[str], language: str) -> tuple[str, str] | None:
    if language == "JavaScript":
        unpack = re.match(r"\s*(?:const|let|var)\s*\{([^}]*)\}\s*=\s*(.+)", line)
        if unpack:
            names = {part.split(":")[-1].split("=")[0].strip() for part in unpack.group(1).split(",")}
            hit = names & wanted
            return (sorted(hit)[0], unpack.group(2)) if hit else None
        match = re.match(r"\s*(?:(?:const|let|var)\s+)?([A-Za-z_$][\w$]*)(?:\s*:\s*[\w<>\[\]| ]+)?\s*\+?=(?!=|>)\s*(.+)",
                         line)
    else:
        match = re.match(r"\s*(\$[A-Za-z_]\w*)\s*\.?=(?!=|>)\s*(.+)", line)
    return (match.group(1), match.group(2)) if match and match.group(1) in wanted else None
