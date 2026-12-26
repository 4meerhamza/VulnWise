"""Checks files that are not program code: .env, settings, database rules and SQL files.

Apps that were built quickly, or with the help of AI, often have correct code and
an open database. These checks look for exactly that.
"""

from __future__ import annotations

import fnmatch
import re
from bisect import bisect_left
from pathlib import Path

from ..collector import SourceFile
from ..models import LIKELY, POTENTIAL
from ..safe import read_regular, without
from . import secrets as S
from .js_checks import public_secret
from .python_checks import Found

ENV_FILE = re.compile(r"(?:^|/)\.env(?:\.[\w.\-]+)?$|(?:^|/)[\w\-]+\.env$")
ENV_EXAMPLE = re.compile(r"example|sample|template|dist|schema|defaults?$|\.d\.ts$", re.I)
ENV_LINE = re.compile(r"(?:export\s{1,9})?(?P<name>[A-Za-z_][\w.]*)\s{0,9}[=:](?P<value>.*)$")
SETTINGS_LINE = re.compile(r"""^\s*["']?(?P<name>[\w.\-]+)["']?\s*[:=]\s*(?P<q>["'])(?P<value>[^"']{6,200})(?P=q)""")


# --- .env files ------------------------------------------------------------------------------
class GitIgnore:
    """Answers one question: does Git ignore this file? Reads the .gitignore files of the project."""

    def __init__(self, root: Path, committed: bool = False):
        self.root = root
        self.committed = committed           # the files come from a Git commit, so .gitignore did not hide them
        self.known: dict[str, list[str]] = {}

    def _patterns(self, folder: str) -> list[str]:
        if folder not in self.known:
            text = (read_regular(self.root / folder / ".gitignore", 200_000) or b"").decode("utf-8", "replace")
            self.known[folder] = [line.strip()[:300] for line in text.splitlines() if line.strip() and not line.startswith("#")][:2000]
        return self.known[folder]

    def ignores(self, rel: str) -> bool:
        if self.committed:
            return False
        parts = rel.split("/")
        ignored = False
        for depth in range(len(parts)):
            folder, inside = "/".join(parts[:depth]), parts[depth:]
            for pattern in self._patterns(folder):
                wanted = not pattern.startswith("!")
                pattern = pattern.lstrip("!").rstrip("/")
                fixed = "/" in pattern
                pattern = pattern.lstrip("/").removeprefix("**/")
                names = ["/".join(inside[:n + 1]) for n in range(len(inside))] if fixed else inside
                if any(fnmatch.fnmatch(name, pattern) for name in names):
                    ignored = wanted
        return ignored


def check_env(source: SourceFile, ignore: GitIgnore) -> list[Found]:
    if ENV_EXAMPLE.search(source.rel.rpartition("/")[2]):
        return check_example(source)
    found, real = [], []
    for number, line in enumerate(source.short_lines, 1):
        match = ENV_LINE.match(line.strip())
        if not match or line.lstrip().startswith("#"):
            continue
        name, value = match["name"], match["value"].split(" #")[0].strip().strip("'\"")
        if public_secret(name) and len(value) > 5 and not S.PLACEHOLDER.match(value):
            found.append(Found("exposed", source.rel, number, LIKELY,
                               f"`{name}` has a public prefix, so its value is put into the page that every visitor downloads.",
                               secret=value))
            continue
        known = S.find_known_key(value)
        if known or S.looks_like_secret_name(name) and S.looks_like_secret_value(value):
            real.append((number, name, known[1] if known else value))
    if real and not ignore.ignores(source.rel):
        names = ", ".join(f"`{name}`" for _, name, _ in real[:3]) + (" and others" if len(real) > 3 else "")
        found.append(Found("envfile", source.rel, real[0][0], LIKELY,
                           f"`{source.rel}` holds real values for {names}, and " + (
                               "it is part of this commit." if ignore.committed else "no .gitignore entry hides it from Git."),
                           secret=real[0][2]))
    for number, _, value in real:
        found.append(Found("", source.rel, number, "", "", secret=value))        # only hides the value in reports
    return found


def check_example(source: SourceFile) -> list[Found]:
    """.env.example is meant to be public, so a real key in it is a leak."""
    found = []
    for number, line in enumerate(source.short_lines, 1):
        known = None if line.lstrip().startswith("#") else S.find_known_key(line)
        if known:
            found.append(Found("secret", source.rel, number, LIKELY,
                               f"This example file is public, but it holds a real {known[0]}.", secret=known[1]))
    return found


def check_settings(source: SourceFile) -> list[Found]:
    """JSON, YAML, TOML and similar files."""
    found = []
    for number, line in enumerate(source.short_lines, 1):
        if not S.QUICK.search(line):
            continue
        known = S.find_known_key(line)
        if known:
            found.append(Found("secret", source.rel, number, LIKELY, f"This file holds a {known[0]}.", secret=known[1]))
            continue
        match = SETTINGS_LINE.match(line)
        if match and not S.is_label(source.rel, match["value"]) and not re.fullmatch(r"[^\W\d_]+", match["value"]) and S.looks_like_secret_name(match["name"]) and S.looks_like_secret_value(match["value"]) \
                and S.entropy(match["value"]) > 2.8 and not re.search(r"[${}<>]|\$\(", match["value"]):
            found.append(Found("secret", source.rel, number, POTENTIAL, f"`{match['name']}` is set to a fixed text in this file.",
                               secret=match["value"]))
    return found


# --- Supabase: SQL files ------------------------------------------------------------------------
CREATE = re.compile(r"\bcreate\s+table\s+(?:if\s+not\s+exists\s+)?(?:\"?public\"?\s*\.\s*)?\"?(?P<name>\w+)\"?\s*\(", re.I)
ENABLE = re.compile(r"\balter\s+table\s+(?:if\s+exists\s+)?(?:only\s+)?(?:\"?public\"?\s*\.\s*)?\"?(?P<name>\w+)\"?\s+"
                    r"(?:force\s+)?(?P<how>enable|disable|force)\s+row\s+level\s+security", re.I)
DROP = re.compile(r"\bdrop\s+table\s+(?:if\s+exists\s+)?(?:\"?public\"?\s*\.\s*)?\"?(?P<name>\w+)\"?", re.I)
POLICY = re.compile(r"\bcreate\s{1,50}policy\s{1,50}(?P<title>\"[^\"]{0,200}\"|\w{1,200})\s{1,50}on\s{1,50}(?:\"?public\"?\s{0,20}\.\s{0,20})?"
                    r"\"?(?P<name>\w{1,200})\"?(?P<rest>[^;]{0,4000});", re.I)
OPEN_RULE = re.compile(r"(?:using|withcheck)\(+true\)", re.I)              # on a text without spaces
SUPABASE_SIGNS = re.compile(r"auth\.uid\(\)|row\s+level\s+security|auth\.users|\bto\s+authenticated\b|\banon\b|supabase", re.I)


def check_sql(sources: list[SourceFile], uses_supabase: bool) -> list[Found]:
    """Looks at all SQL files together, because one file creates a table and a later one protects it."""
    sources = sorted(sources, key=lambda s: s.rel)
    if not uses_supabase and not any("supabase" in s.rel.lower() or SUPABASE_SIGNS.search(s.text) for s in sources):
        return []
    tables: dict[str, tuple[SourceFile, int]] = {}
    protected: dict[str, bool] = {}
    found = []
    for source in sources:
        text = _without_comments(source.text)
        breaks = [m.start() for m in re.finditer("\n", text)]
        events = [(m.start(), "create", m) for m in CREATE.finditer(text)] + [(m.start(), "rls", m) for m in ENABLE.finditer(text)] \
            + [(m.start(), "drop", m) for m in DROP.finditer(text)] + [(m.start(), "policy", m) for m in POLICY.finditer(text)]
        for position, kind, match in sorted(events, key=lambda e: e[0]):
            name, line = match["name"].lower(), bisect_left(breaks, position) + 1
            before = text[max(0, position):match.end()]
            if kind == "create" and not re.search(r"table\s+(?:if\s+not\s+exists\s+)?\"?(?!public)\w+\"?\s*\.", before, re.I):
                tables.setdefault(name, (source, line))
            elif kind == "rls":
                protected[name] = match["how"].lower() != "disable"
                if match["how"].lower() == "disable":
                    found.append(Found("rls", source.rel, line, LIKELY, f"Row level security is switched off for the table `{name}`."))
            elif kind == "drop":
                tables.pop(name, None)
            elif kind == "policy" and OPEN_RULE.search(re.sub(r"\s+", "", match["rest"])):
                rest = match["rest"]
                command = re.search(r"\bfor\s+(select|insert|update|delete|all)\b", rest, re.I)
                command = command.group(1).lower() if command else "all"
                if command == "select" or re.search(r"\bto\s+\"?service_role", rest, re.I):
                    continue                                  # reading can be public on purpose, such as a product list
                who = "Every logged-in user" if re.search(r"\bto\s+authenticated\b", rest, re.I) else "Everyone"
                may = {"all": "read, change and delete", "insert": "add", "update": "change", "delete": "delete"}[command]
                found.append(Found("rls", source.rel, line, LIKELY if command != "insert" else POTENTIAL,
                                   f"The policy {match['title']} has the condition `true`. {who} may {may} all rows of `{name}`."
                                   if command != "insert" else
                                   f"The policy {match['title']} has the condition `true`. {who} may add rows to `{name}`."))
    for name, (source, line) in tables.items():
        if name not in protected:
            found.append(Found("rls", source.rel, line, LIKELY,
                               f"The table `{name}` is created, but row level security is never switched on for it."))
    return found


def _without_comments(text: str) -> str:
    """Remove SQL comments but keep the line numbers."""
    return re.sub(r"--[^\n]*", "", without(text, "/*", "*/"))


# --- Firebase ---------------------------------------------------------------------------------------
FIREBASE_ALLOW = re.compile(r"\ballow\b(?P<rule>[^;]{0,600});")
FIREBASE_TIMED = re.compile(r"if request\.time ?< ?timestamp\.date\([^)]*\)")
FIREBASE_JSON = re.compile(r"\"\.(?P<what>read|write)\"\s{0,50}:\s{0,50}(?:true|\"true\")")


def check_firebase(source: SourceFile) -> list[Found]:
    found = []
    text = re.sub(r"//[^\n]*", "", source.text)
    breaks = [m.start() for m in re.finditer("\n", text)]

    def add(position: int, what: str, timed: bool) -> None:
        changes = re.search(r"write|create|update|delete", what)
        if timed:
            message = "These are the test rules of Firebase: everyone may use the database until the date in the rule."
        else:
            message = f"Everyone may {'read and change' if changes and 'read' in what else 'change' if changes else 'read'} this data."
        found.append(Found("rules", source.rel, bisect_left(breaks, position) + 1, LIKELY if changes else POTENTIAL, message))

    for match in FIREBASE_ALLOW.finditer(text):
        what, _, condition = (part.strip() for part in " ".join(match["rule"].split()).partition(":"))
        timed = bool(FIREBASE_TIMED.fullmatch(condition))
        if re.fullmatch(r"[\w ,]+", what) and (condition in ("", "if true") or timed):
            add(match.start(), what, timed)
    for match in FIREBASE_JSON.finditer(text):
        add(match.start(), match["what"], False)
    return found
