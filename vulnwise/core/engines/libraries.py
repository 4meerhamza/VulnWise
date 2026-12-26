"""Finds libraries with published security holes, without using the internet.

The list in vulnwise/data comes from the GitHub Advisory Database (CC BY 4.0).
The names and versions of your libraries never leave your computer.
"""

from __future__ import annotations

import gzip
import json
import re
from dataclasses import dataclass
from functools import lru_cache

from ..collector import SourceFile
from ..models import HIGH, LIKELY, LOW, MEDIUM, POTENTIAL
from ..paths import resource_dir
from .python_checks import Found

LOCK_FILES = {"package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock", "composer.lock",
              "poetry.lock", "uv.lock", "pdm.lock", "pipfile.lock"}
LIST_FILES = {"package.json", "composer.json", "pyproject.toml", "pipfile"}
REQUIREMENTS = re.compile(r"(?:^|/)(?:requirements[\w.\-]*|constraints|dev-requirements)\.(?:txt|in)$|(?:^|/)requirements/[\w.\-]+\.txt$", re.I)
LEVELS = {3: (HIGH, "critical"), 2: (HIGH, "high"), 1: (MEDIUM, "medium"), 0: (LOW, "low")}


def is_library_file(rel: str) -> bool:
    name = rel.rpartition("/")[2].lower()
    return name in LOCK_FILES or name in LIST_FILES or bool(REQUIREMENTS.search(rel))


@lru_cache(None)
def database() -> dict:
    try:
        with gzip.open(resource_dir() / "data" / "libraries.json.gz", "rt", encoding="utf-8") as file:
            return json.load(file)
    except (OSError, ValueError):
        return {"date": "", "packages": {}}


@dataclass
class Library:
    system: str                  # npm, PyPI or Packagist
    name: str
    version: str
    file: str
    line: int
    direct: bool = True
    dev: bool = False
    range: str = ""              # "^", "~" or ">=" when only the allowed versions are known
    place: SourceFile | None = None      # the file to show, when the line is not known yet


# --- Comparing versions --------------------------------------------------------------------
PRE = {"dev": -4, "a": -3, "alpha": -3, "canary": -3, "b": -2, "beta": -2, "c": -1, "rc": -1, "pre": -1, "preview": -1, "next": -1}


def version_key(text: str) -> tuple:
    text = text[:80].strip().lstrip("vV=").partition("+")[0].lower()      # Python refuses numbers with thousands of digits
    main = re.match(r"\d+(?:\.\d+)*", text)
    numbers = [int(n) for n in main.group(0).split(".")] if main else [0]
    while len(numbers) < 4:
        numbers.append(0)
    rest = text[main.end():] if main else text
    word = re.search(r"[a-z]+", rest)
    level = 0
    if word:
        level = 1 if word.group(0) in ("post", "patch", "p", "pl") else PRE.get(word.group(0), -1)
    elif rest.startswith("-"):
        level = -1
    digits = tuple(int(n) for n in re.findall(r"\d+", rest)) if level else ()
    return tuple(numbers), level, digits


def affected(version: str, spans: list) -> bool:
    key = version_key(version)
    for start, fixed, last in spans:
        if key < version_key(start) and start not in ("0", ""):
            continue
        if fixed and key >= version_key(fixed) or last and key > version_key(last):
            continue
        return True
    return False


# --- Reading the files of package managers ---------------------------------------------------
def line_of(source: SourceFile, name: str) -> int:
    pattern = re.compile(r"""(?:^|["'\s/])""" + re.escape(name) + r"""(?=["'\s=<>~!@\[:;,]|$)""", re.I)
    for number, line in enumerate(source.lines, 1):
        if pattern.search(line):
            return number
    return 1


def _json(source: SourceFile) -> dict:
    try:
        data = json.loads(source.text)
    except (ValueError, RecursionError):
        try:                                              # bun.lock allows commas at the end of a list
            data = json.loads(re.sub(r",(\s{0,200}[}\]])", r"\1", source.text))
        except (ValueError, RecursionError):
            return {}
    return data if isinstance(data, dict) else {}


def read_package_lock(source: SourceFile, direct: dict) -> list[Library]:
    data, out = _json(source), []
    if isinstance(data.get("packages"), dict):
        for path, entry in data["packages"].items():
            name = entry.get("name") or path.rpartition("node_modules/")[2]
            if path and entry.get("version") and "node_modules/" in path and not entry.get("link"):
                out.append(Library("npm", name, entry["version"], source.rel, 0,
                                   name in direct and path.count("node_modules/") == 1, bool(entry.get("dev"))))
        return out

    def old(entries: dict, depth=0):
        for name, entry in entries.items():
            if isinstance(entry, dict) and entry.get("version"):
                out.append(Library("npm", name, entry["version"], source.rel, 0, name in direct and depth == 0, bool(entry.get("dev"))))
                if depth < 6:
                    old(entry.get("dependencies") or {}, depth + 1)
    old(data.get("dependencies") or {})
    return out


def read_yarn(source: SourceFile, direct: dict) -> list[Library]:
    out = []
    for block in re.split(r"\n(?=\S)", source.text):
        head = re.match(r'"?((?:@[^/"\s]+/)?[^@"\s,]+)@([^\n]+):', block[:2000])
        version = re.search(r'^[ \t]+version:?[ \t]+"?([^"\s]+)', block[:20_000], re.M)
        if head and version and "workspace:" not in head.group(2):
            wanted = direct.get(head.group(1), ("",))[0]
            out.append(Library("npm", head.group(1), version.group(1), source.rel, 0, bool(wanted) and wanted in head.group(2)))
    return out


def read_pnpm(source: SourceFile, direct: dict) -> list[Library]:
    out, seen = [], set()
    chosen = {}
    for match in re.finditer(r"^ {1,30}'?((?:@[^/'\s]{1,100}/)?[^@'\s:]{1,200})'?:\n {1,30}specifier: [^\n]{1,500}\n {1,30}version: '?([\w.\-+]{1,80})", source.text, re.M):
        chosen.setdefault(match.group(1), set()).add(match.group(2))
    for match in re.finditer(r"^  '?/?((?:@[^/'\s]{1,100}/)?[^@'\s/(]{1,200})[@/](\d[\w.\-+]{0,80})[^\n]{0,1000}:[ \t]{0,9}(?:\{\})?$", source.text, re.M):
        spot = match.group(1), match.group(2)
        if spot not in seen:
            seen.add(spot)
            out.append(Library("npm", *spot, source.rel, 0, spot[0] in direct and (
                spot[0] not in chosen or spot[1] in chosen[spot[0]])))
    return out


def read_bun(source: SourceFile, direct: dict) -> list[Library]:
    out = []
    for key, entry in (_json(source).get("packages") or {}).items():
        if isinstance(entry, list) and entry and isinstance(entry[0], str) and "@" in entry[0][1:]:
            name, _, version = entry[0].rpartition("@")
            if re.match(r"\d", version):
                out.append(Library("npm", name, version, source.rel, 0, key in direct))
    return out


def read_toml_lock(source: SourceFile, direct: dict) -> list[Library]:
    return [Library("PyPI", name, version, source.rel, 0, not direct or _python_name(name) in direct) for name, version in
            re.findall(r'\[\[package\]\][ \t\r]{0,9}\nname = "([^"\n]{1,200})"[ \t\r]{0,9}\nversion = "([^"\n]{1,80})"', source.text)]


def read_pipfile_lock(source: SourceFile, direct: dict) -> list[Library]:
    out = []
    for part in ("default", "develop"):
        for name, entry in (_json(source).get(part) or {}).items():
            version = entry.get("version", "") if isinstance(entry, dict) else ""
            if version.startswith("=="):
                out.append(Library("PyPI", name, version[2:], source.rel, 0, not direct or _python_name(name) in direct, part == "develop"))
    return out


def read_composer(source: SourceFile, direct: dict) -> list[Library]:
    out, data = [], _json(source)
    for part in ("packages", "packages-dev"):
        for entry in data.get(part) or []:
            if isinstance(entry, dict) and re.match(r"v?\d", str(entry.get("version", ""))):
                out.append(Library("Packagist", entry.get("name", ""), entry["version"].lstrip("v"), source.rel, 0,
                                   entry.get("name") in direct, part.endswith("dev")))
    return out


READERS = {"package-lock.json": read_package_lock, "npm-shrinkwrap.json": read_package_lock, "yarn.lock": read_yarn,
           "pnpm-lock.yaml": read_pnpm, "bun.lock": read_bun, "poetry.lock": read_toml_lock, "uv.lock": read_toml_lock,
           "pdm.lock": read_toml_lock, "pipfile.lock": read_pipfile_lock, "composer.lock": read_composer}


def _python_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def lowest(wanted: str) -> tuple[str, str] | None:
    """`^14.1.0` becomes ("14.1.0", "^")."""
    wanted = re.sub(r"\s+", "", str(wanted)[:120])
    match = re.match(r"(?:npm:(?:@?[^@]+)@)?\s*([\^~]|>=|==|=|v)?\s*v?(\d+(?:\.\d+)*(?:[-.]?(?:a|b|rc|alpha|beta|canary)[\w.\-]*)?)\s*$", wanted)
    if not match:
        match = re.match(r"([\^~]|>=|~=)\s*(\d+(?:\.\d+)*)", wanted)
        if not match:
            return None
    sign = (match.group(1) or "").replace("~=", "~")
    return match.group(2), "" if sign in ("=", "==", "v") else sign


def direct_npm(source: SourceFile) -> dict:
    """{name: (wanted version, is it only for development)}"""
    data, out = _json(source), {}
    for part in ("devDependencies", "optionalDependencies", "dependencies"):
        for name, wanted in (data.get(part) or {}).items() if isinstance(data.get(part), dict) else ():
            out[name] = str(wanted), part == "devDependencies"
    return out


def read_requirements(source: SourceFile) -> list[Library]:
    out = []
    for number, line in enumerate(source.lines, 1):
        match = re.match(r"([A-Za-z0-9][\w.\-]*)\s*(?:\[[^\]]*\])?\s*(==|>=|~=|<=|<)\s*([\w.]+)", re.sub(r"\s+", "", line[:300]))
        if match:
            sign = {"==": "", "~=": "~", "<=": "<"}.get(match.group(2), match.group(2))
            out.append(Library("PyPI", match.group(1), match.group(3), source.rel, number, range=sign))
    return out


def read_pyproject(source: SourceFile) -> list[Library]:
    out = []
    for number, line in enumerate(source.lines, 1):
        line = re.sub(r"\s+", "", line[:300])
        match = re.match(r"""["']([A-Za-z0-9][\w.\-]*)(?:\[[^\]]*\])?\s*(==|>=|~=)\s*([\w.]+)[^"']*["']""", line) \
            or re.match(r"""([A-Za-z0-9][\w.\-]*)\s*=\s*(?:\{[^}]*version\s*=\s*)?["'](\^|~|==|>=)?(\d[\w.]*)["']""", line)
        if match and match.group(1).lower() not in ("version", "python", "requires-python", "line-length", "target-version"):
            out.append(Library("PyPI", match.group(1), match.group(3), source.rel, number,
                               range={"==": "", None: "", "~=": "~"}.get(match.group(2), match.group(2))))
    return out


def _part(source: SourceFile, name: str) -> dict:
    part = _json(source).get(name)
    return part if isinstance(part, dict) else {}


def _careful(reader, source: SourceFile, names: dict) -> list[Library]:
    """A lock file can hold anything, for example a number where a name should be. That must not stop the scan."""
    try:
        read = reader(source, names)
    except (AttributeError, TypeError, KeyError, IndexError, ValueError, RecursionError):
        return []
    return [lib for lib in read if isinstance(lib.name, str) and isinstance(lib.version, str) and lib.name and lib.version]


# --- Putting it together ---------------------------------------------------------------------------
def check_libraries(sources: list[SourceFile]) -> list[Found]:
    folders: dict[str, dict[str, SourceFile]] = {}
    for source in sources:
        folder, _, name = source.rel.rpartition("/")
        folders.setdefault(folder, {})[name.lower()] = source
    found: list[Found] = []
    npm_locked = [folder for folder, files in folders.items() if any(n in files for n in (
        "package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock"))]
    for folder, files in folders.items():
        libraries: list[Library] = []
        package = files.get("package.json")
        direct = direct_npm(package) if package else {}
        composer = files.get("composer.json")
        php_direct = {name: str(wanted) for part in ("require", "require-dev") for name, wanted in _part(composer, part).items()} if composer else {}
        python_files = [f for n, f in files.items() if REQUIREMENTS.search(f.rel)]
        python = [lib for f in python_files for lib in read_requirements(f)]
        project = files.get("pyproject.toml") or files.get("pipfile")
        python_direct = {_python_name(lib.name): lib for lib in read_pyproject(project)} if project else {}
        python_locked = False
        for name, reader in READERS.items():
            if name not in files:
                continue
            names = direct if "npm" in name or reader in (read_package_lock, read_yarn, read_pnpm, read_bun) else \
                php_direct if name == "composer.lock" else python_direct
            read = _careful(reader, files[name], names)
            python_locked |= bool(read) and read[0].system == "PyPI"
            for lib in read:
                place = package if lib.system == "npm" else composer if lib.system == "Packagist" else project
                if lib.system == "npm" and lib.name in direct:
                    lib.dev = direct[lib.name][1]
                lib.place = place if lib.direct and place is not None else files[name]
            libraries += read
        inside_locked = any(folder == f or folder.startswith(f + "/") or not f for f in npm_locked)
        if direct and not inside_locked:
            for name, (wanted, dev) in direct.items():
                version = lowest(wanted)
                if version:
                    libraries.append(Library("npm", name, version[0], package.rel, 0, True, dev, version[1], package))
        libraries += python
        if project and not python_locked:
            libraries += python_direct.values()
        found += _judge(libraries)
    return found


def _judge(libraries: list[Library]) -> list[Found]:
    packages, found, done, known = database()["packages"], [], set(), {}
    for lib in sorted(libraries, key=lambda item: not item.direct):
        name = _python_name(lib.name) if lib.system == "PyPI" else lib.name.lower()
        key = lib.system, name, lib.version
        if key not in known:
            known[key] = [p for p in packages.get(lib.system, {}).get(name, ()) if affected(lib.version, p[4])]
        problems = known[key]
        if lib.place is not None:
            lib.file = lib.place.rel
        if not problems or (lib.system, name, lib.version, lib.file) in done:
            continue
        done.add((lib.system, name, lib.version, lib.file))
        level = max(p[2] for p in problems)
        if not lib.direct and (level < 2 or lib.dev):
            continue                                       # too many small warnings hide the important ones
        fixed = best_fix(lib.version, problems, packages[lib.system][name])
        if lib.range and fixed and _allows(lib, fixed):
            continue                                       # a fresh installation gets the fixed version by itself
        severity, word = LEVELS[level]
        worst = next(p for p in problems if p[2] == level)
        count = f"has {len(problems)} known security problems, the worst one is {word}" if len(problems) > 1 else \
            f"has a known security problem ({word})"
        subject = f"`{lib.name}` {lib.range}{lib.version}"
        message = f"{subject} {count}: {worst[3].rstrip('.')} ({worst[1] or worst[0]})."
        if not lib.direct:
            message += " Another library in your project brings it in."
        if lib.dev:
            message += " It is only used during development, so visitors cannot reach it."
            severity = LOW
        item = Found("library", lib.file, lib.line or line_of(lib.place, lib.name), LIKELY if lib.direct and not lib.range else POTENTIAL, message, severity)
        item.fix = (f"Update {lib.name} from {lib.version} to {fixed} or newer, then test your app." if fixed else
                    f"There is no fixed version of {lib.name} yet. Look for another library, or read the advisory {worst[0]}.")
        item.example = _command(lib, fixed) if fixed else f"https://github.com/advisories/{worst[0]}"
        found.append(item)
    return found


def _allows(lib: Library, version: str) -> bool:
    have, new = version_key(lib.version)[0], version_key(version)[0]
    if lib.range == "^":
        return have[0] == new[0] and (have[0] > 0 or have[1] == new[1])
    if lib.range == "~":
        return have[:2] == new[:2] or lib.system == "PyPI" and lib.version.count(".") == 1 and have[0] == new[0]
    return lib.range in (">=", ">")


def best_fix(version: str, problems: list, all_problems: list) -> str:
    """The lowest newer version without known problems, in the same main version when possible."""
    now = version_key(version)
    options = {span[1] for p in problems for span in p[4] if span[1] and version_key(span[1]) > now}
    options |= {span[1] for p in all_problems for span in p[4] if span[1] and version_key(span[1]) > now}
    good = [o for o in options if version_key(o)[1] >= 0 and not any(affected(o, p[4]) for p in all_problems)]
    good.sort(key=lambda o: (version_key(o)[0][0] != now[0][0], version_key(o)))
    return good[0] if good else ""


def _command(lib: Library, fixed: str) -> str:
    if lib.system == "npm":
        return f"npm install {lib.name}@{fixed}" if lib.direct else "npm audit fix"
    if lib.system == "Packagist":
        return f"composer require {lib.name}:^{fixed}" if lib.direct else f"composer update {lib.name}"
    return f'pip install "{lib.name}>={fixed}"'
