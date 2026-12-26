"""Gets the files of a Git commit, for the check before `git push`.

The files on the disk can differ from what is pushed: a hole may be fixed on the disk but not committed yet, or the other way
round. So the check reads the commit itself. Nothing in it is run, and links and submodules are left out.
"""

from __future__ import annotations

import os
import subprocess
import tempfile
from pathlib import Path, PurePosixPath

from .collector import MAX_LOCK_BYTES, MAX_ZIP_TOTAL_BYTES, renamed_note, wanted_name, write_inside
from .models import ScanResult
from .safe import find_program, name_text
from .scanner import ScanOptions, scan


class GitError(Exception):
    pass


def run_git(folder: str, *arguments: str, stdin=None, stdout=subprocess.PIPE) -> subprocess.CompletedProcess:
    program = find_program("git")
    if program is None:
        raise GitError("Git is not installed.")
    environment = {**os.environ, "GIT_NO_REPLACE_OBJECTS": "1", "GIT_OPTIONAL_LOCKS": "0", "GIT_NO_LAZY_FETCH": "1"}
    return subprocess.run([program, "-C", folder, *arguments], stdin=stdin or subprocess.DEVNULL, stdout=stdout, stderr=subprocess.PIPE, env=environment)


def scan_commit(folder: str, commit: str, options: ScanOptions | None = None) -> ScanResult:
    with tempfile.TemporaryDirectory(prefix="vulnwise-commit-", ignore_cleanup_errors=True) as place:
        base = Path(place).resolve() / "files"
        base.mkdir()
        changed = _write_files(folder, commit, base, Path(place))
        options = options or ScanOptions()
        options.committed = True
        result = scan(base, options)
        result.name = name_text(Path(folder).resolve().name)
        result.notes[:0] = renamed_note([name_text(name) for name in changed])
        return result


def _write_files(folder: str, commit: str, base: Path, place: Path) -> list[str]:
    listed = run_git(folder, "ls-tree", "-r", "-z", "-l", "--full-tree", commit)
    if listed.returncode:
        raise GitError(listed.stderr.decode("utf-8", "replace").strip()[:300] or "Git could not read the commit.")
    wanted, total, changed = [], 0, []
    for entry in listed.stdout.split(b"\0"):
        head, _, raw = entry.partition(b"\t")
        parts = head.split()
        if len(parts) != 4 or not parts[0].startswith(b"100") or not parts[3].isdigit():       # a normal file, no link and no submodule
            continue
        name, size = PurePosixPath(os.fsdecode(raw)), int(parts[3])
        if not wanted_name(name) or size > MAX_LOCK_BYTES:
            continue
        total += size
        if total > MAX_ZIP_TOTAL_BYTES:
            raise GitError("This commit has more than 500 MB of files.")
        wanted.append((parts[2].decode("ascii"), name))
    names, contents = place / "names", place / "contents"
    names.write_text("".join(f"{number}\n" for number, _ in wanted), encoding="ascii")
    with open(names, "rb") as stdin, open(contents, "wb") as stdout:
        if run_git(folder, "cat-file", "--batch", stdin=stdin, stdout=stdout).returncode:
            raise GitError("Git could not read the files of the commit.")
    with open(contents, "rb") as stream:
        for _, name in wanted:
            head = stream.readline().split()
            if len(head) != 3:
                raise GitError(f"Git could not read {name_text(str(name))}.")
            data = stream.read(int(head[2]))
            stream.read(1)
            out, renamed = write_inside(base, name)
            with out:
                out.write(data)
            if renamed:
                changed.append(str(name))
    contents.unlink()
    return changed
