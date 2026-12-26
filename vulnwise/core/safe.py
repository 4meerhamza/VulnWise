"""Small helpers for text, files and programs that must not be trusted.

A scanned project may be made by an attacker. It can hold links to endless devices, file names with control
characters, or its own `git.exe`. Everything that needs care in more than one place is here.
"""

from __future__ import annotations

import os
import re
import stat
from pathlib import Path

# Control characters can clear a terminal or change its colours. The others turn the direction of text around or are
# invisible, so code on the screen would look different from what it does.
INVISIBLE = re.compile("[\x00-\x08\x0b-\x1f\x7f-\x9f\u061c\u200b\u200e\u200f\u2028-\u202e\u2060-\u2069\ufeff\ud800-\udfff]")


def printable(text: str) -> str:
    """Text for a terminal, a report or an AI: characters that nobody can see are shown as \ufffd."""
    return INVISIBLE.sub("\ufffd", text)


def name_text(name: str) -> str:
    """A file name as normal text. Linux allows names that are not valid UTF-8, and Git can carry them."""
    return name.encode("utf-8", "backslashreplace").decode("utf-8")


def read_regular(path: Path, limit: int) -> bytes | None:
    """The first `limit` bytes of a normal file. None for links, devices, pipes and files that cannot be read.
    A link to /dev/zero would otherwise fill the memory, and a pipe would wait for ever."""
    try:
        if not stat.S_ISREG(os.lstat(path).st_mode):
            return None
        number = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0))
        with os.fdopen(number, "rb") as file:
            return file.read(limit) if stat.S_ISREG(os.fstat(number).st_mode) else None
    except OSError:
        return None


def find_program(name: str) -> str | None:
    """The full path of an installed program.

    Windows looks in the current folder first when a program is started by its short name, and so does shutil.which.
    A scanned project could hold its own git.exe. So only the folders in PATH count, never the current one."""
    here = os.path.normcase(os.getcwd())
    for folder in os.environ.get("PATH", "").split(os.pathsep):
        folder = folder.strip().strip('"')
        if not os.path.isabs(folder) or os.path.normcase(os.path.normpath(folder)) == here:
            continue
        file = os.path.join(folder, name + (".exe" if os.name == "nt" else ""))
        if os.path.isfile(file) and os.access(file, os.X_OK):
            return file
    return None


def private(path: Path) -> None:
    """Only this user may read the file or folder. (On Windows, the user folder is private already.)"""
    if os.name == "posix":
        try:
            path.chmod(0o700 if path.is_dir() else 0o600)
        except OSError:
            pass


def between(text: str, start: str, end: str):
    """Yields (position, inside) for every start...end, like the pattern start(.*?)end. A pattern of that kind reads the
    rest of the text again for every `start` without an `end`, so a small file could keep the app busy for hours."""
    position = 0
    while (first := text.find(start, position)) >= 0:
        last = text.find(end, first + len(start))
        if last < 0:
            return
        yield first, text[first + len(start):last]
        position = last + len(end)


def without(text: str, start: str, end: str) -> str:
    """Removes every start...end, but keeps the line breaks inside, so that line numbers stay right."""
    out, position = [], 0
    for first, inside in between(text, start, end):
        out += [text[position:first], "\n" * inside.count("\n")]
        position = first + len(start) + len(inside) + len(end)
    return "".join(out) + text[position:]
