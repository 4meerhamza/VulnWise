"""Step 1: find the code files, and open ZIP files safely.

VulnWise reads code written by strangers, so nothing here trusts the input:
files are only read, never run, and a ZIP cannot write outside its own folder.
"""

from __future__ import annotations

import fnmatch
import os
import re
import stat
import zipfile
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

LANGUAGE_BY_SUFFIX = {
    ".py": "Python",
    ".js": "JavaScript", ".jsx": "JavaScript", ".mjs": "JavaScript", ".cjs": "JavaScript",
    ".ts": "JavaScript", ".tsx": "JavaScript", ".mts": "JavaScript", ".cts": "JavaScript",
    ".vue": "JavaScript", ".svelte": "JavaScript", ".astro": "JavaScript",
    ".php": "PHP",
}
TEMPLATE_SUFFIXES = {".html", ".htm", ".jinja", ".jinja2", ".j2", ".ejs", ".hbs", ".handlebars", ".mustache", ".pug", ".twig"}
SETTINGS_SUFFIXES = {".json", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".conf", ".properties", ".sql", ".rules", ".sh", ".lock",
                     ".txt", ".in", ".tf", ".pem", ".key"}
SETTINGS_NAMES = re.compile(r"^(?:\.env(?:\..+)?|[\w\-]+\.env|dockerfile(?:\..+)?|pipfile(?:\.lock)?|\.npmrc|\.pypirc|id_rsa|id_ed25519)$", re.I)
SKIP_NAMES = re.compile(r"\.(?:min|bundle|chunk)\.[cm]?js$|\.d\.ts$|^(?:tsconfig|jsconfig|components|manifest|\.eslintrc|\.prettierrc)"
                        r"[\w.\-]*\.json$", re.I)
LANGUAGES = ["Python", "JavaScript", "PHP"]

SKIP_DIRS = {
    ".git", ".hg", ".svn", ".idea", ".vscode", "__pycache__", ".tox", ".nox", ".mypy_cache",
    ".pytest_cache", "venv", ".venv", "env", "virtualenv", "site-packages", "node_modules",
    "bower_components", "vendor", "dist", "build", ".next", ".eggs", ".nuxt", ".output", ".svelte-kit", ".turbo",
    ".vercel", ".netlify", ".cache", ".expo", ".gradle", ".dart_tool", "coverage", "storybook-static", ".wrangler",
}

MAX_FILE_BYTES = 1_000_000
MAX_FILES = 10_000
MAX_TOTAL_BYTES = 30_000_000        # reading code takes about 50 times its size in memory
MAX_LOCK_BYTES = 25_000_000         # lists of libraries are long, but cheap to read
MAX_LINE = 5_000                    # only code made by a tool has lines like this

MAX_ZIP_ENTRIES = 50_000
MAX_ZIP_TOTAL_BYTES = 500_000_000
MAX_ZIP_RATIO = 200


class UnsafeArchive(Exception):
    """The ZIP file is damaged or tries to do something it should not."""


@dataclass
class SourceFile:
    path: Path
    rel: str                 # path inside the project, always with /
    language: str            # "Python", "JavaScript", "PHP", "Template" or "Settings"
    text: str

    @property
    def lines(self) -> list[str]:
        if not hasattr(self, "_lines"):
            self._lines = self.text.splitlines()
        return self._lines


@dataclass
class Collection:
    root: Path
    files: list[SourceFile] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def by_language(self, language: str) -> list[SourceFile]:
        return [f for f in self.files if f.language == language]


def collect(target: Path, languages: set[str]) -> Collection:
    """Find every supported file in `target`, which can be a folder or one file."""
    target = target.resolve()
    if not target.exists():
        raise FileNotFoundError(f"{target} does not exist.")
    root = target if target.is_dir() else target.parent
    result = Collection(root=root)
    paths = [target] if target.is_file() else _walk(target)
    skip = _ignore_list(root) if target.is_dir() else []

    too_big = total = copies = left_out = 0
    for path in paths:
        suffix = path.suffix.lower()
        language = LANGUAGE_BY_SUFFIX.get(suffix)
        if language is None and suffix in TEMPLATE_SUFFIXES and languages & {"Python", "JavaScript"}:
            language = "Template"
        elif language is None and (suffix in SETTINGS_SUFFIXES or SETTINGS_NAMES.match(path.name)):
            language = "Settings"
        if language is None or (language in LANGUAGES and language not in languages) or SKIP_NAMES.search(path.name):
            continue
        if skip and _is_ignored(path.relative_to(root).as_posix(), skip):
            left_out += 1
            continue
        is_lock = language == "Settings" and is_library_list(path.name)
        if len(result.files) >= MAX_FILES:
            result.notes.append(f"Only the first {MAX_FILES:,} files were scanned.")
            break
        try:
            size = path.stat().st_size
            if size > (MAX_LOCK_BYTES if is_lock else MAX_FILE_BYTES):
                too_big += language != "Settings"
                continue
            total += 0 if is_lock else size
            if total > MAX_TOTAL_BYTES:
                result.notes.append("This folder has more than 30 MB of code, so only the first part was scanned. "
                                    "Scan one of its subfolders to check the rest.")
                break
            text = path.read_bytes().decode("utf-8-sig", errors="replace")
        except OSError as error:
            result.notes.append(f"Could not read {path.name}: {error.strerror or error}")
            continue
        if language == "JavaScript" and _is_library_copy(text):
            copies += 1
            continue
        result.files.append(SourceFile(path, path.relative_to(root).as_posix(), language, text))
    if left_out:
        result.notes.append(f"Skipped {left_out} file(s) because of .vulnwiseignore.")
    if copies:
        result.notes.append(f"Skipped {copies} JavaScript file(s) that are copies of a library or were made by a build tool.")
    if too_big:
        result.notes.append(f"Skipped {too_big} file(s) larger than 1 MB.")
    return result


def _ignore_list(root: Path) -> list[str]:
    """.vulnwiseignore holds one folder or pattern per line, for example  examples/  or  *.generated.ts"""
    try:
        text = (root / ".vulnwiseignore").read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    return [line.strip().strip("/") for line in text.splitlines() if line.strip() and not line.startswith("#")]


def _is_ignored(rel: str, patterns: list[str]) -> bool:
    parts = rel.split("/")
    folders = ["/".join(parts[:n + 1]) for n in range(len(parts))]
    return any(fnmatch.fnmatch(name, pattern) for pattern in patterns for name in folders + parts)


LIBRARY_HEAD = re.compile(r"\A\s*(?:[;!]?\s*)/\*[!*]?[^/]{0,600}?(?:\bv?\d+\.\d+\.\d+|@license|@version)", re.S)


def _is_library_copy(text: str) -> bool:
    """jquery.js, a file from a build tool, and so on: not written in this project."""
    lines = text.split("\n", 400)[:400]
    if any(len(line) > MAX_LINE for line in lines):
        return True
    long = sum(len(line) for line in lines) / len(lines) > 180 and len(lines) > 10
    return long or len(text) > 400_000 or len(text) > 30_000 and bool(LIBRARY_HEAD.match(text))


def is_library_list(name: str) -> bool:
    return name.lower() in {"package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock", "composer.lock",
                            "poetry.lock", "uv.lock", "pdm.lock", "pipfile.lock"}


SCRIPT = re.compile(r"<script(?P<head>[^>]*)>(?P<code>.*?)</script\s*>", re.I | re.S)
FRONT = re.compile(r"\A---\n(?P<code>.*?)\n---", re.S)


def script_part(source: SourceFile) -> SourceFile | None:
    """The JavaScript inside an .html, .vue, .svelte or .astro file, on the same line numbers."""
    text = source.text
    spots = [m.span("code") for m in SCRIPT.finditer(text) if m["code"].strip() and not re.search(
        r"type\s*=\s*[\"'](?!module|text/javascript|application/javascript|text/babel|ts)", m["head"], re.I)]
    if source.rel.endswith(".astro") and FRONT.search(text):
        spots.insert(0, FRONT.search(text).span("code"))
    if not spots:
        return None
    out, last = [], 0
    for start, end in spots:
        out += [re.sub(r"[^\n]", " ", text[last:start]), text[start:end]]
        last = end
    return SourceFile(source.path, source.rel, "JavaScript", "".join(out))


def _walk(root: Path):
    for folder, dirs, names in os.walk(root, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d.lower() not in SKIP_DIRS and not _is_virtualenv(Path(folder, d)))
        for name in sorted(names):
            path = Path(folder, name)
            if not path.is_symlink():       # a link could point outside the project
                yield path


def _is_virtualenv(folder: Path) -> bool:
    return (folder / "pyvenv.cfg").exists()


def extract_zip(archive: Path, destination: Path) -> None:
    """Unpack `archive` into `destination`, refusing dangerous archives.

    Blocks "Zip Slip" (names such as ../../etc/passwd), links, and "zip bombs"
    (small files that unpack to an enormous size).
    """
    try:
        with zipfile.ZipFile(archive) as bundle:
            entries = bundle.infolist()
            if len(entries) > MAX_ZIP_ENTRIES:
                raise UnsafeArchive("The ZIP has too many files.")
            for entry in entries:
                _check_entry(entry)
            if sum(e.file_size for e in entries) > MAX_ZIP_TOTAL_BYTES:
                raise UnsafeArchive("The ZIP unpacks to more than 500 MB.")

            base = destination.resolve()
            written = 0
            for entry in entries:
                if entry.is_dir():
                    continue
                name = PurePosixPath(entry.filename.replace("\\", "/"))
                suffix = name.suffix.lower()
                if not (suffix in LANGUAGE_BY_SUFFIX or suffix in TEMPLATE_SUFFIXES or suffix in SETTINGS_SUFFIXES
                        or SETTINGS_NAMES.match(name.name) or name.name in (".gitignore", ".vulnwiseignore")):
                    continue             # only unpack what will be scanned
                if any(part.lower() in SKIP_DIRS for part in name.parts[:-1]):
                    continue
                target = (base / name).resolve()
                if not target.is_relative_to(base):
                    raise UnsafeArchive(f"The ZIP tries to write outside its folder: {entry.filename}")
                target.parent.mkdir(parents=True, exist_ok=True)
                with bundle.open(entry) as source, open(target, "wb") as out:
                    # Count real bytes: the size written in the ZIP can be a lie.
                    while chunk := source.read(65_536):
                        written += len(chunk)
                        if written > MAX_ZIP_TOTAL_BYTES:
                            raise UnsafeArchive("The ZIP unpacks to more than 500 MB.")
                        out.write(chunk)
    except (zipfile.BadZipFile, RuntimeError, NotImplementedError, EOFError) as error:
        raise UnsafeArchive(f"The ZIP could not be opened: {error}") from error


def _check_entry(entry: zipfile.ZipInfo) -> None:
    name = entry.filename.replace("\\", "/")
    parts = PurePosixPath(name).parts
    if name.startswith("/") or ".." in parts or (parts and ":" in parts[0]):
        raise UnsafeArchive(f"The ZIP tries to write outside its folder: {entry.filename}")
    if stat.S_ISLNK(entry.external_attr >> 16):
        raise UnsafeArchive(f"The ZIP contains a link: {entry.filename}")
    if entry.file_size > 10_000_000 and entry.file_size > MAX_ZIP_RATIO * max(entry.compress_size, 1):
        raise UnsafeArchive("The ZIP looks like a zip bomb.")
