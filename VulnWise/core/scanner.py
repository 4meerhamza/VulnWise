"""Runs a whole scan: collect -> engines -> one common format -> scoring.

The GUI calls `scan()`. A command line tool can call the same function.
"""

from __future__ import annotations

import ast
import re
import tempfile
import time
import zipfile
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Callable

from . import collector
from .catalog import CATALOG
from .collector import Collection, SourceFile
from .engines import js_reader, libraries, php_reader, project_checks, secrets, templates
from .engines.js_checks import check_javascript
from .engines.js_flow import JsEngine
from .engines.php_flow import PhpEngine, check_php
from .engines.python_checks import Found, check_project
from .engines.python_flow import FlowAnalyzer, Hit
from .engines.python_project import Project
from .engines.semgrep_engine import Cancelled, SemgrepError, find_semgrep, rebuild_path, run_semgrep
from .models import (EVIDENCE_ORDER, LIKELY, LIKELY_FALSE, POTENTIAL, SEVERITY_ORDER, Finding, ScanResult, Step,
                     make_fingerprint)

ANALYZER = "VulnWise analyzer"
RULES_ENGINE = "VulnWise checks"
SEMGREP_ENGINE = "Semgrep"

CONTEXT_LINES = 6
JINJA = {".html", ".htm", ".jinja", ".jinja2", ".j2"}
TEST_FILE = re.compile(r"(?:^|/)(?:\w+-)*tests?(?:-\w+)*/|(?:^|/)[\w\-.]*[\-_.]tests?[\-_.][\w\-.]*$|(?:^|/)(?:testutils?|spec|__tests__|__mocks__|cypress|e2e|fixtures?|\.maestro|playwright)/|"
                       r"(?:^|/)(?:test_[^/]*|[^/]*_test|conftest)\.py$|\.(?:test|spec|stories|e2e)\.[cm]?[jt]sx?$|Test\.php$|(?:^|/)\.env\.(?:test|ci|e2e)$|(?:^|/)(?:ci|test|testing)\.py$|(?:^|/)(?:playwright|vitest|jest|cypress)[\w.]*\.\w+$|(?:^|/)[\w\-]*e2e[\w\-]*\.\w+$", re.I)
SEED_FILE = re.compile(r"(?:^|/)(?:seeds?|seeders?|factories)/|(?:^|/)[\w\-]*seed(?:er)?s?\.[\w.]+$", re.I)
IGNORE = re.compile(r"(?:#|//|/\*|<!--|--)\s*vulnwise:\s*ignore\b", re.I)

Progress = Callable[[int, str], None]


@dataclass
class ScanOptions:
    languages: set[str] = field(default_factory=lambda: set(collector.LANGUAGES))
    use_semgrep: bool = False            # a second opinion, when Semgrep is installed
    check_libraries: bool = True


def scan(target: Path, options: ScanOptions | None = None, progress: Progress = lambda percent, text: None,
         should_stop: Callable[[], bool] = lambda: False) -> ScanResult:
    """Scan a folder, a single file or a ZIP file."""
    target = Path(target)
    options = options or ScanOptions()
    if target.is_file() and zipfile.is_zipfile(target):
        with tempfile.TemporaryDirectory(prefix="vulnwise-zip-", ignore_cleanup_errors=True) as folder:
            progress(2, "Opening the ZIP file safely")
            collector.extract_zip(target, Path(folder))
            return _scan(Path(folder), target, options, progress, should_stop)
    if target.is_file() and target.suffix.lower() == ".zip":
        raise collector.UnsafeArchive("This ZIP file is damaged and could not be opened.")
    return _scan(target, target, options, progress, should_stop)


def _scan(folder: Path, shown: Path, options: ScanOptions, progress: Progress, should_stop) -> ScanResult:
    started = time.perf_counter()
    result = ScanResult(project=str(shown.resolve()), name=shown.stem if shown.suffix == ".zip" else shown.name,
                        started=datetime.now().isoformat(timespec="seconds"))

    def check_stop():
        if should_stop():
            raise Cancelled

    progress(5, "Looking for code files")
    files = collector.collect(folder, options.languages)
    result.notes += files.notes
    result.files_scanned = dict(Counter(f.language for f in files.files if f.language in collector.LANGUAGES))
    settings = files.by_language("Settings")
    pages = files.by_language("Template")
    scripts = [part for page in pages if "JavaScript" in options.languages for part in [collector.script_part(page)] if part]
    if scripts and "JavaScript" not in result.files_scanned:
        result.files_scanned["JavaScript"] = len(scripts)
    if not result.files_scanned and not settings:
        result.notes.append("No Python, JavaScript or PHP files were found here.")
        result.seconds = round(time.perf_counter() - started, 2)
        return result
    check_stop()

    merger = Merger(files)
    python_files, php_files = files.by_language("Python"), files.by_language("PHP")
    js_files = []
    for source in files.by_language("JavaScript"):
        if source.rel.endswith((".vue", ".svelte", ".astro")):
            for found in templates.check_component(source):
                merger.add_found(found)
            source = collector.script_part(source)
        if source is not None:
            js_files.append(source)
    js_files += scripts
    for source in pages:
        if source.path.suffix.lower() not in JINJA:
            for found in templates.check_page_template(source):
                merger.add_found(found)

    if python_files:
        progress(12, "Reading the Python code")
        project = Project([source for source in python_files if not TEST_FILE.search(source.rel)])
        if project.broken:
            result.notes.append(_partly_read(project.broken, "Python"))
        for module in project.modules:
            merger.functions[module.source.rel] = [(n.name, n.lineno, n.end_lineno) for n in ast.walk(module.tree)
                                                   if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]
        check_stop()
        progress(20, "Following untrusted data through the Python code")
        for hit in FlowAnalyzer(project, should_stop).run():
            merger.add_hit(hit)
        check_stop()
        for found in check_project(project):
            merger.add_found(found)
        for source in python_files:
            if TEST_FILE.search(source.rel):
                _find_secrets(source, merger)
        for source in pages:
            if source.path.suffix.lower() in JINJA:
                for found in templates.check_template(source):
                    merger.add_found(found)

    for language, sources, reader, engine_type, checks, percent in (
            ("JavaScript", js_files, js_reader.read, JsEngine, check_javascript, 38),
            ("PHP", php_files, php_reader.read, PhpEngine, check_php, 62)):
        if not sources:
            continue
        progress(percent, f"Reading the {language} code")
        modules = []
        for source in sources:
            if TEST_FILE.search(source.rel):
                continue                             # test code is not part of the running app, so only its keys matter
            check_stop()
            try:
                modules.append(reader(source))
            except RecursionError:
                result.notes.append(f"{source.rel} is too deeply nested to read.")
        broken = [m.rel for m in modules if m.broken and self_written(m.rel)]
        if broken:
            result.notes.append(_partly_read(broken, language))
        for module in modules:
            merger.functions[module.rel] = [(fn.name, fn.line, fn.end) for fn in module.functions if fn.name]
        progress(percent + 8, f"Following untrusted data through the {language} code")
        engine = engine_type(modules, should_stop)
        for hit in engine.run():
            merger.add_hit(hit)
        check_stop()
        for found in checks(engine):
            merger.add_found(found)
        for source in sources:
            _find_secrets(source, merger)

    progress(82, "Checking keys, settings and database rules")
    ignore = project_checks.GitIgnore(files.root)
    sql_files = []
    for source in settings:
        name = source.rel.rpartition("/")[2].lower()
        if project_checks.ENV_FILE.search(source.rel):
            checked = project_checks.check_env(source, ignore)
        elif name.endswith(".sql"):
            sql_files.append(source)
            checked = []
        elif name.endswith(".rules") or name in ("database.rules.json", "firestore.rules", "storage.rules"):
            checked = project_checks.check_firebase(source)
        elif collector.is_library_list(name) or name.endswith((".txt", ".in", ".lock")):
            checked = []
        else:
            checked = project_checks.check_settings(source)
        for found in checked:
            merger.add_found(found)
    package_text = " ".join(s.text for s in settings if s.rel.endswith("package.json"))
    for found in project_checks.check_sql(sql_files, "@supabase/" in package_text):
        merger.add_found(found)
    check_stop()

    if options.check_libraries:
        progress(86, "Comparing your libraries with the list of known security holes")
        lists = [s for s in settings if libraries.is_library_file(s.rel)]
        for found in libraries.check_libraries(lists):
            merger.add_found(found)
        if lists and libraries.database()["date"]:
            result.libraries_from = libraries.database()["date"]
    result.engines.append(ANALYZER)
    check_stop()

    code_files = python_files + [s for s in js_files if not s.rel.endswith((".html", ".htm", ".vue", ".svelte", ".astro"))] + php_files
    code_files = [s for s in code_files if not TEST_FILE.search(s.rel)]
    if options.use_semgrep and code_files:
        if find_semgrep():
            progress(90, "Asking Semgrep for a second opinion")
            try:
                matches, notes = run_semgrep(code_files, should_stop)
                result.notes += notes
                result.engines.append(SEMGREP_ENGINE)
                for match in matches:
                    merger.add_semgrep(match)
            except SemgrepError as error:
                result.notes.append(str(error))
        else:
            result.notes.append("Semgrep is not installed, so there is no second opinion from it.")
    check_stop()

    progress(97, "Sorting the results")
    result.findings, result.ignored = merger.finish()
    result.seconds = round(time.perf_counter() - started, 2)
    progress(100, "Done")
    return result


def self_written(rel: str) -> bool:
    """Scripts inside page templates often contain template tags, so broken syntax there is normal."""
    return not rel.endswith(tuple(collector.TEMPLATE_SUFFIXES))


def _partly_read(broken: list[str], language: str) -> str:
    shown = ", ".join(broken[:3]) + (" and others" if len(broken) > 3 else "")
    return f"{len(broken)} {language} file(s) have unusual or broken syntax, so only a part could be read: {shown}."


def _find_secrets(source: SourceFile, merger: "Merger") -> None:
    is_translation = secrets.TRANSLATIONS.search(source.rel)
    for number, line in enumerate(source.lines, 1):
        found = secrets.find_known_key(line[:3000]) if is_translation else secrets.find_in_text(line[:3000])
        if found and not secrets.public_by_design(source.lines, number, found[0]):
            merger.add_found(Found("secret", source.rel, number, LIKELY, f"A secret is written in the code: {found[0]}.",
                                   secret=found[1]))


class Merger:
    """Turns the output of all engines into one list of Findings without doubles."""

    def __init__(self, files: Collection):
        self.sources: dict[str, SourceFile] = {f.rel: f for f in files.files}
        self.found: dict[tuple[str, int, str], Finding] = {}
        self.masks: dict[tuple[str, int], str] = {}
        self.functions: dict[str, list[tuple[str, int, int]]] = {}

    # --- one method per engine ---------------------------------------------------
    def add_hit(self, hit: Hit) -> None:
        steps = list(hit.flow.steps) if hit.flow else []
        if TEST_FILE.search(hit.file) or hit.vuln == "random" and SEED_FILE.search(hit.file):
            return                                  # test code is not part of the running app
        self._add(Finding(
            vuln_id=hit.vuln, file=hit.file, line=hit.line, language=self._language(hit.file),
            severity=CATALOG[hit.vuln].severity, evidence=hit.evidence,
            message=hit.message or self._describe(hit), engines=[ANALYZER], steps=steps,
            protections=hit.protections, helper_code=self._helpers(steps, hit)))

    def add_found(self, found: Found) -> None:
        if found.secret:
            self.masks[(found.file, found.line)] = found.secret
        if not found.vuln:
            return
        if TEST_FILE.search(found.file) and found.vuln != "library":
            if not (found.vuln == "secret" and secrets.find_known_key(found.secret)):
                return                              # invented passwords in tests are normal, real keys are not
            found.evidence = POTENTIAL
            found.message += " This is a test file, so it may be on purpose."
        if SEED_FILE.search(found.file) and found.vuln == "secret" and not secrets.find_known_key(found.secret):
            found.evidence = POTENTIAL
            found.message += " This file fills a database with first data. Make sure that this value never reaches the real app."
        self._add(Finding(
            vuln_id=found.vuln, file=found.file, line=found.line,
            language=self._language(found.file),
            severity=found.severity or CATALOG[found.vuln].severity, evidence=found.evidence,
            message=found.message, engines=[RULES_ENGINE], fix=found.fix, example=found.example))

    def _language(self, file: str) -> str:
        language = self.sources[file].language
        if language == "Template":
            if file.endswith((".ejs", ".hbs", ".handlebars", ".mustache", ".pug")):
                return "JavaScript"
            return "PHP" if file.endswith(".twig") else "Python" if any(
                s.language == "Python" for s in self.sources.values()) else "JavaScript"
        return language

    def add_semgrep(self, match: dict) -> None:
        source = self.sources.get(match["file"])
        if source is None:
            return
        steps = []
        if source.language != "Python" and match["evidence"] == LIKELY:
            steps = rebuild_path(source, match["line"], "Reaches the dangerous call")
        self._add(Finding(
            vuln_id=match["vuln"], file=match["file"], line=match["line"], language=source.language,
            severity=match["severity"] or CATALOG[match["vuln"]].severity, evidence=match["evidence"],
            message=match["message"], engines=[SEMGREP_ENGINE], steps=steps, path_reconstructed=bool(steps)))

    # --- helpers -------------------------------------------------------------------
    def _add(self, new: Finding) -> None:
        name = f"library {new.example}" if new.vuln_id == "library" else new.vuln_id      # several can be on one line
        key = (new.file, new.line, name)
        old = self.found.get(key)
        if old is None and new.engines == [SEMGREP_ENGINE]:
            old = self._same_statement(new)
            if old is None and new.evidence == LIKELY:
                new.evidence = POTENTIAL            # our own analyzer did not agree
        if old is None:
            self.found[key] = new
            return
        for engine in new.engines:
            if engine not in old.engines:
                old.engines.append(engine)
        # Our Python analyzer understands checks such as "if x in ALLOWED", so its opinion
        # on evidence stays. Otherwise the stronger evidence wins.
        if ANALYZER not in old.engines and EVIDENCE_ORDER[new.evidence] < EVIDENCE_ORDER[old.evidence]:
            old.evidence, old.message = new.evidence, new.message
            old.steps, old.path_reconstructed = new.steps or old.steps, new.path_reconstructed

    def _same_statement(self, new: Finding) -> Finding | None:
        """Engines may point to different lines of one call that spans several lines."""
        for distance in (1, 2, 3, -1):
            other = self.found.get((new.file, new.line - distance, new.vuln_id))
            if other and ANALYZER in other.engines:
                text = "\n".join(self.sources[new.file].lines[other.line - 1:max(new.line, other.line)])
                if distance < 0 or text.count("(") > text.count(")") or new.line - other.line == 0:
                    return other
        return None

    @staticmethod
    def _describe(hit: Hit) -> str:
        source = hit.flow.label if hit.flow else "a value"
        if hit.vuln == "random":
            return f"`{source}` is used to make {hit.sink}. Its values can be predicted."
        kind = hit.flow.kind if hit.flow else "web"
        if kind == "stored":
            return (f"A value from the database is given to {hit.sink} without escaping. This is a problem if a user could "
                    "store text there, for example a name or a comment.")
        origin = {"web": "Data from the request", "page": "Data from the browser"}.get(kind, "Data typed by the user")
        text = f"{origin} ({source}) reaches {hit.sink}."
        if hit.evidence == LIKELY_FALSE:
            return f"{text} A protection was found on the way, so this is probably safe."
        if hit.protections:
            return f"{text} There is a check on the way, but it may not be enough."
        if hit.flow and hit.flow.kind == "local":
            return f"{text} This matters only if someone you do not trust can run the program."
        return f"{text} No protection was found on the way."

    def _helpers(self, steps: list[Step], hit: Hit) -> list[Step]:
        """The code of other functions on the path. The AI needs it to judge, for example, a clean() function."""
        helpers, seen = [], set()
        names = set(re.findall(r"`([A-Za-z_][\w.]*)`", " ".join([s.label for s in steps] + hit.protections)))
        for file in {s.file for s in steps}:
            source = self.sources.get(file)
            if source is None:
                continue
            for name, first, last in self.functions.get(file, ()):
                holds_sink = file == hit.file and first <= hit.line <= last
                if name in names and not holds_sink and (file, first) not in seen and len(helpers) < 4:
                    seen.add((file, first))
                    helpers.append(Step(file, first, "\n".join(source.lines[first - 1:min(last, first + 29)]), name))
        return helpers

    def finish(self) -> tuple[list[Finding], int]:
        kept, ignored = [], 0
        self._drop_doubles()
        for finding in self.found.values():
            lines = self.sources[finding.file].lines
            around = lines[max(0, finding.line - 2):finding.line]
            if around and (IGNORE.search(around[-1]) or (
                    len(around) == 2 and IGNORE.search(around[0]) and re.match(r"\s*\{?(?:#|//|/\*|<!--|--)", around[0]))):
                ignored += 1
                continue
            first = max(1, finding.line - CONTEXT_LINES)
            last = min(len(lines), finding.line + CONTEXT_LINES)
            finding.context = [(n, self._mask(finding.file, n, lines[n - 1])[:400]) for n in range(first, last + 1)]
            finding.steps = [Step(s.file, s.line, self._mask(s.file, s.line, s.code), s.label) for s in finding.steps]
            finding.helper_code = [
                Step(h.file, h.line, "\n".join(self._mask(h.file, h.line + i, text)
                                               for i, text in enumerate(h.code.split("\n"))), h.label)
                for h in finding.helper_code]
            kept.append(finding)
        kept.sort(key=lambda f: (EVIDENCE_ORDER[f.evidence] == 2, SEVERITY_ORDER[f.severity], f.vuln_id == "library",
                                 EVIDENCE_ORDER[f.evidence], f.file, f.line))
        counts: Counter = Counter()
        for number, finding in enumerate(kept, 1):
            finding.id = f"F-{number:03}"
        for finding in sorted(kept, key=lambda f: (f.file, f.line)):
            spot = (finding.vuln_id, finding.file, finding.code_line)
            finding.fingerprint = make_fingerprint(*spot, counts[spot])
            counts[spot] += 1
        return kept, ignored

    def _drop_doubles(self) -> None:
        """An XSS warning on a line that is already reported as template injection adds nothing."""
        for (file, line, vuln) in list(self.found):
            if vuln == "xss" and (file, line, "ssti") in self.found:
                del self.found[(file, line, vuln)]

    def _mask(self, file: str, line: int, text: str) -> str:
        secret = self.masks.get((file, line))
        return secrets.mask(text, secret) if secret else text
