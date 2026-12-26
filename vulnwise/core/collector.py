"""Step 1: find the code files, and open ZIP files safely.

VulnWise reads code written by strangers, so nothing here trusts the input:
files are only read, never run, and a ZIP cannot write outside its own folder.
"""

from __future__ import annotations

import errno
import fnmatch
import hashlib
import lzma
import os
import re
import stat
import zipfile
import zlib
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

from .safe import name_text, read_regular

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

# These folders never hold the code of the project itself.
SKIP_DIRS = {
    ".git", ".hg", ".svn", ".idea", ".vscode", "__pycache__", ".tox", ".nox", ".mypy_cache", ".pytest_cache", ".venv",
    "site-packages", "node_modules", "bower_components", ".next", ".eggs", ".nuxt", ".output", ".svelte-kit", ".turbo",
    ".vercel", ".netlify", ".cache", ".expo", ".gradle", ".dart_tool", ".wrangler",
}
# These names have two meanings. `vendor` can hold libraries, but app/api/vendor/ is a page of a shop. So the folder is only
# left out when there is a sign that somebody else's code or generated code is inside, and the user is told about it.
ENVIRONMENTS = {"venv", "env", "virtualenv"}
GENERATED = {"dist", "build", "coverage", "storybook-static"}
MANIFESTS = {"package.json", "pyproject.toml", "setup.py", "composer.json"}         # a build folder is next to one of these
PUBLIC_DIRS = {"static", "public", "assets", "media", "js", "css", "third_party", "wwwroot"}

MAX_FILE_BYTES = 1_000_000
MAX_FILES = 10_000
MAX_TOTAL_BYTES = 30_000_000        # reading code takes about 50 times its size in memory
MAX_LOCK_BYTES = 25_000_000         # lists of libraries are long, but cheap to read
MAX_TOTAL_LOCK_BYTES = 150_000_000
MAX_LINE = 5_000                    # only code made by a tool has lines like this
SHORT_LINE = 3_000                  # checks that look at single lines read this much of each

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

    @property
    def short_lines(self) -> list[str]:
        """The lines without the end of extremely long ones, for checks that would become slow on them."""
        return [line[:SHORT_LINE] for line in self.lines]


@dataclass
class Collection:
    root: Path
    files: list[SourceFile] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def by_language(self, language: str) -> list[SourceFile]:
        return [f for f in self.files if f.language == language]


def collect(target: Path, languages: set[str], use_ignore_file: bool = True) -> Collection:
    """Find every supported file in `target`, which can be a folder or one file."""
    target = target.resolve()
    if not target.exists():
        raise FileNotFoundError(f"{target} does not exist.")
    root = target if target.is_dir() else target.parent
    result = Collection(root=root)
    folders_left_out: list[str] = []
    paths = [target] if target.is_file() else _walk(target, folders_left_out)
    skip = _ignore_list(root) if target.is_dir() and use_ignore_file else []

    # Code and settings are counted apart. Otherwise a pile of useless .json files could use up the room for the code.
    count, total, full = {"code": 0, "settings": 0}, {"code": 0, "settings": 0, "lists": 0}, set()
    too_big, copies, left_out, unreadable, used = [], [], [], [], set()
    for path in paths:
        suffix = path.suffix.lower()
        language = LANGUAGE_BY_SUFFIX.get(suffix)
        if language is None and suffix in TEMPLATE_SUFFIXES and languages & {"Python", "JavaScript"}:
            language = "Template"
        elif language is None and (suffix in SETTINGS_SUFFIXES or SETTINGS_NAMES.match(path.name)):
            language = "Settings"
        if language is None or language in LANGUAGES and language not in languages:
            continue
        rel = name_text(path.relative_to(root).as_posix())
        while rel in used:                       # two strange names can look the same as text
            rel += "?"
        if skip and _is_ignored(rel, skip):
            left_out.append(rel)
            continue
        if SKIP_NAMES.search(path.name):
            if re.search(r"\.[cm]?js$", path.name, re.I):
                copies.append(rel)
            continue
        kind = "settings" if language == "Settings" else "code"
        is_lock = kind == "settings" and is_library_list(path.name)
        if kind in full:
            continue
        if count[kind] >= MAX_FILES:
            result.notes.append(f"Only the first {MAX_FILES:,} {'settings' if kind == 'settings' else 'code'} files were scanned.")
            full.add(kind)
            continue
        try:
            size = path.stat().st_size
        except OSError:
            unreadable.append(rel)
            continue
        if size > (MAX_LOCK_BYTES if is_lock else MAX_FILE_BYTES):
            if language != "Settings":
                too_big.append(rel)
            continue
        purse = "lists" if is_lock else kind
        total[purse] += size
        if total[purse] > (MAX_TOTAL_LOCK_BYTES if is_lock else MAX_TOTAL_BYTES):
            if purse not in full:
                result.notes.append("This folder has more than 30 MB of code, so only the first part was scanned. "
                                    "Scan one of its subfolders to check the rest." if purse == "code" else
                                    "This folder has too many settings files or lists of libraries, so only the first part was checked.")
            full.add(purse)
            continue
        data = read_regular(path, MAX_LOCK_BYTES if is_lock else MAX_FILE_BYTES)
        if data is None:
            unreadable.append(rel)
            continue
        text = data.decode("utf-8-sig", errors="replace").replace("\r\n", "\n")
        if language == "JavaScript" and _is_library_copy(text):
            copies.append(rel)
            continue
        count[kind] += 1
        used.add(rel)
        result.files.append(SourceFile(path, rel, language, text))
    if folders_left_out:
        result.notes.append(f"Not scanned, because these folders seem to hold libraries or generated code: {_some(folders_left_out)}.")
    if left_out:
        result.notes.append(f"Skipped {len(left_out)} file(s) because of .vulnwiseignore: {_some(left_out)}.")
    if copies:
        result.notes.append(f"Skipped {len(copies)} JavaScript file(s) that are copies of a library or were made by a build tool: {_some(copies)}.")
    if too_big:
        result.notes.append(f"Skipped {len(too_big)} file(s) larger than 1 MB: {_some(too_big)}.")
    if unreadable:
        result.notes.append(f"Could not read {len(unreadable)} file(s): {_some(unreadable)}.")
    return result


def _some(names: list[str]) -> str:
    return ", ".join(names[:3]) + (" and others" if len(names) > 3 else "")


def _ignore_list(root: Path) -> list[str]:
    """.vulnwiseignore holds one folder or pattern per line, for example  examples/  or  *.generated.ts"""
    text = (read_regular(root / ".vulnwiseignore", 100_000) or b"").decode("utf-8", "replace")
    return [line.strip().strip("/") for line in text.splitlines() if line.strip().strip("/") and not line.startswith("#")][:1000]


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


SCRIPT_END = re.compile(r"</script\s{0,20}>", re.I)
SCRIPT_START = re.compile(r"<script(?=[\s>/])", re.I)
FRONT = re.compile(r"\A---\n(?P<code>.*?)\n---", re.S)


def _script_spots(text: str):
    """Yields (attributes, start, end) of every <script>. Goes through the text once, also when a tag is never closed."""
    position = 0
    while opened := SCRIPT_START.search(text, position):
        quote, end = "", -1
        for number in range(opened.end(), min(len(text), opened.end() + 2000)):
            letter = text[number]
            if quote:
                quote = "" if letter == quote else quote
            elif letter in "\"'":
                quote = letter
            elif letter == ">":
                end = number
                break
        if end < 0:
            end = text.find(">", opened.end())            # a broken tag: take the next >
            if end < 0:
                return
        closed = SCRIPT_END.search(text, end + 1)
        if not closed:
            return
        yield text[opened.end():end], end + 1, closed.start()
        position = closed.end()


def script_part(source: SourceFile) -> SourceFile | None:
    """The JavaScript inside an .html, .vue, .svelte or .astro file, on the same line numbers."""
    text = source.text
    spots = [(start, end) for head, start, end in _script_spots(text) if text[start:end].strip() and not re.search(
        r"type\s{0,9}=\s{0,9}[\"'](?!module|text/javascript|application/javascript|text/babel|ts)", head, re.I)]
    if source.rel.endswith(".astro") and (front := FRONT.search(text)):
        spots.insert(0, front.span("code"))
        spots = [spot for n, spot in enumerate(spots) if n == 0 or spot[0] >= spots[0][1]]
    if not spots:
        return None
    out, last = [], 0
    for start, end in spots:
        out += [re.sub(r"[^\n]", " ", text[last:start]), text[start:end]]
        last = end
    return SourceFile(source.path, source.rel, "JavaScript", "".join(out))


def _walk(root: Path, left_out: list[str]):
    for folder, dirs, names in os.walk(root, followlinks=False):
        keep = []
        for name in sorted(dirs):
            if name.lower() in SKIP_DIRS:
                continue
            if _is_foreign(root, Path(folder), name, {n.lower() for n in names}):
                left_out.append(name_text((Path(folder) / name).relative_to(root).as_posix()))
            else:
                keep.append(name)
        dirs[:] = keep
        for name in sorted(names):
            path = Path(folder, name)
            try:
                normal = stat.S_ISREG(os.lstat(path).st_mode)
            except OSError:
                continue
            if normal:                      # a link could point outside the project, and a pipe would wait for ever
                yield path


def _is_foreign(root: Path, parent: Path, name: str, beside: set[str]) -> bool:
    """Is there a sign that this folder holds libraries or generated code?"""
    low, folder = name.lower(), parent / name
    if (folder / "conda-meta").is_dir() or low in ENVIRONMENTS and (folder / "pyvenv.cfg").is_file():
        return True
    if low == "vendor":
        return any((folder / sign).exists() for sign in ("autoload.php", "composer", "modules.txt")) \
            or any(part.lower() in PUBLIC_DIRS for part in parent.relative_to(root).parts[-3:])
    return low in GENERATED and (low == "storybook-static" or bool(MANIFESTS & beside)
                                 or low == "coverage" and (folder / "index.html").is_file())


def wanted_name(name: PurePosixPath) -> bool:
    """Would this file of a ZIP or a Git commit be scanned? Only such files are unpacked."""
    suffix = name.suffix.lower()
    return (suffix in LANGUAGE_BY_SUFFIX or suffix in TEMPLATE_SUFFIXES or suffix in SETTINGS_SUFFIXES
            or bool(SETTINGS_NAMES.match(name.name)) or name.name in (".gitignore", ".vulnwiseignore")) \
        and not any(part.lower() in SKIP_DIRS for part in name.parts[:-1])


DEVICE = re.compile(r"(?:con|prn|aux|nul|com\d|lpt\d|conin\$|conout\$)[\s.]*(?:\.|$)", re.I)


def write_inside(base: Path, name: PurePosixPath):
    """Opens a new file for a file of a ZIP or a Git commit. It is always inside of `base`, whatever the name is.
    A name that is dangerous, or not allowed on this computer, is changed. It is not left out, because then code could hide
    behind a strange name. Returns the open file and whether the name was changed."""
    parts = [re.sub(r'[\\:*?"<>|\x00-\x1f]', "_", part) if part.strip(" .") else "_" for part in name.parts if part != "/"] or ["_"]
    if os.name == "nt":                      # con.py is not a file on Windows, but the screen
        parts = ["_" + part if DEVICE.match(part) else part for part in parts]
    short = hashlib.sha256(str(name).encode("utf-8", "surrogateescape")).hexdigest()[:12]
    choices = (parts, ["_renamed", short, parts[-1]], ["_renamed", short + PurePosixPath(parts[-1]).suffix[:12]])
    for number, choice in enumerate(choices):
        target = base.joinpath(*choice)
        try:
            if not target.resolve().is_relative_to(base) or target.exists():
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            return open(target, "xb"), number > 0 or tuple(parts) != name.parts
        except OSError as error:
            if error.errno == errno.ENOSPC or number == len(choices) - 1:
                raise
    raise OSError(errno.EEXIST, f"{name} is in it more than once")


def extract_zip(archive: Path, destination: Path) -> list[str]:
    """Unpack `archive` into `destination`, refusing dangerous archives. Returns notes for the user.

    Blocks "Zip Slip" (names such as ../../etc/passwd), links, and "zip bombs"
    (small files that unpack to an enormous size).
    """
    changed: list[str] = []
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
                name = PurePosixPath(entry.filename.replace("\\", "/"))
                if entry.is_dir() or not wanted_name(name):
                    continue
                try:
                    out, renamed = write_inside(base, name)
                except OSError as error:
                    if error.errno == errno.EEXIST:
                        continue                         # the same name twice
                    raise
                if renamed:
                    changed.append(name_text(entry.filename))
                with bundle.open(entry) as source, out:
                    # Count real bytes: the size written in the ZIP can be a lie.
                    while chunk := source.read(65_536):
                        written += len(chunk)
                        if written > MAX_ZIP_TOTAL_BYTES:
                            raise UnsafeArchive("The ZIP unpacks to more than 500 MB.")
                        out.write(chunk)
    except OSError as error:
        if error.errno == errno.ENOSPC:
            raise
        raise UnsafeArchive(f"The ZIP could not be opened. It seems to be damaged: {error}") from error
    except (zipfile.BadZipFile, zlib.error, lzma.LZMAError, RuntimeError, NotImplementedError, EOFError, ValueError) as error:
        raise UnsafeArchive(f"The ZIP could not be opened. It seems to be damaged: {error}") from error
    return renamed_note(changed)


def renamed_note(changed: list[str]) -> list[str]:
    return [f"{len(changed)} file(s) have a name that is not allowed or not safe, so they are listed under another name: {_some(changed)}."] if changed else []


def _check_entry(entry: zipfile.ZipInfo) -> None:
    name = entry.filename.replace("\\", "/")
    parts = PurePosixPath(name).parts
    if name.startswith("/") or ".." in parts or (parts and ":" in parts[0]):
        raise UnsafeArchive(f"The ZIP tries to write outside its folder: {entry.filename}")
    if stat.S_ISLNK(entry.external_attr >> 16):
        raise UnsafeArchive(f"The ZIP contains a link: {entry.filename}")
    if entry.file_size > 10_000_000 and entry.file_size > MAX_ZIP_RATIO * max(entry.compress_size, 1):
        raise UnsafeArchive("The ZIP looks like a zip bomb.")
