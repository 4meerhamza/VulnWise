"""Scan history, review decisions and cached AI answers, in one SQLite file."""

from __future__ import annotations

import json
import sqlite3
from contextlib import closing
from pathlib import Path

from .engines import secrets
from .models import DISMISSED, FINGERPRINT_KIND, LIKELY_FALSE, UNREVIEWED, ScanResult
from .paths import data_dir
from .safe import private

SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY, project TEXT NOT NULL, name TEXT NOT NULL, started TEXT NOT NULL,
    files INTEGER NOT NULL, high INTEGER NOT NULL, medium INTEGER NOT NULL, low INTEGER NOT NULL,
    data TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS scans_by_project ON scans (project, id);
CREATE TABLE IF NOT EXISTS reviews (
    project TEXT NOT NULL, fingerprint TEXT NOT NULL, status TEXT NOT NULL, PRIMARY KEY (project, fingerprint));
CREATE TABLE IF NOT EXISTS ai_answers (key TEXT PRIMARY KEY, answer TEXT NOT NULL);
"""
SCANS_TO_KEEP = 200
VERSION = 2                      # of the content of this file


class Storage:
    """Every method opens its own connection, so it can be used from any thread."""

    def __init__(self, path: Path | None = None):
        self.path = path or data_dir() / "history.db"
        with closing(self._connect()) as db, db:
            db.executescript(SCHEMA)
            if db.execute("PRAGMA user_version").fetchone()[0] < VERSION:
                self._clean_old_scans(db)
                db.execute(f"PRAGMA user_version = {VERSION}")
        private(self.path)

    @staticmethod
    def _clean_old_scans(db: sqlite3.Connection) -> None:
        """Versions before 1.0.2 did not hide every secret, for example the lines of a private key."""
        for number, text in db.execute("SELECT id, data FROM scans").fetchall():
            try:
                data = json.loads(text)
                for finding in data["findings"]:
                    hidden = secrets.key_lines([line for _, line in finding["context"]])
                    plain = finding["language"] == "Settings"
                    finding["context"] = [[n, secrets.DOTS if place in hidden else secrets.hide_in_line(line, plain)]
                                          for place, (n, line) in enumerate(finding["context"], 1)]
                    for step in finding["steps"] + finding["helper_code"]:
                        step["code"] = "\n".join(secrets.hide_in_line(line, plain) for line in step["code"].split("\n"))
                    finding["ai"] = None
                db.execute("UPDATE scans SET data = ? WHERE id = ?", (json.dumps(data), number))
            except (ValueError, KeyError, TypeError):
                db.execute("DELETE FROM scans WHERE id = ?", (number,))
        db.execute("DELETE FROM ai_answers")

    def _connect(self) -> sqlite3.Connection:
        return sqlite3.connect(self.path, timeout=10)

    # --- scans ------------------------------------------------------------------------
    def save_scan(self, result: ScanResult) -> int:
        with closing(self._connect()) as db, db:
            cursor = db.execute(
                "INSERT INTO scans (project, name, started, files, high, medium, low, data) VALUES (?,?,?,?,?,?,?,?)",
                (result.project, result.name, result.started, result.total_files, *severity_counts(result),
                 json.dumps(result.to_dict())))
            result.scan_id = cursor.lastrowid
            db.execute("DELETE FROM scans WHERE id NOT IN (SELECT id FROM scans ORDER BY id DESC LIMIT ?)",
                       (SCANS_TO_KEEP,))
        return result.scan_id

    def update_scan(self, result: ScanResult) -> None:
        """Save changes such as review decisions and AI explanations."""
        if result.scan_id is None:
            return
        with closing(self._connect()) as db, db:
            db.execute("UPDATE scans SET high=?, medium=?, low=?, data=? WHERE id=?",
                       (*severity_counts(result), json.dumps(result.to_dict()), result.scan_id))

    def list_scans(self) -> list[dict]:
        with closing(self._connect()) as db:
            db.row_factory = sqlite3.Row
            return [dict(row) for row in db.execute(
                "SELECT id, project, name, started, files, high, medium, low FROM scans ORDER BY id DESC")]

    def load_scan(self, scan_id: int) -> ScanResult | None:
        with closing(self._connect()) as db:
            row = db.execute("SELECT data FROM scans WHERE id = ?", (scan_id,)).fetchone()
        if row is None:
            return None
        result = ScanResult.from_dict(json.loads(row[0]))
        result.scan_id = scan_id
        self.apply_reviews(result)
        return result

    def previous_scan(self, result: ScanResult) -> ScanResult | None:
        """The scan of the same project before this one, when both can be compared."""
        with closing(self._connect()) as db:
            row = db.execute("SELECT id FROM scans WHERE project = ? AND id < ? ORDER BY id DESC LIMIT 1",
                             (result.project, result.scan_id or 1 << 60)).fetchone()
        previous = self.load_scan(row[0]) if row else None
        return previous if previous and previous.kind == result.kind == FINGERPRINT_KIND else None

    def delete_scan(self, scan_id: int) -> None:
        with closing(self._connect()) as db, db:
            db.execute("DELETE FROM scans WHERE id = ?", (scan_id,))

    # --- review decisions ---------------------------------------------------------------
    def set_review(self, project: str, fingerprint: str, status: str) -> None:
        with closing(self._connect()) as db, db:
            if status == UNREVIEWED:
                db.execute("DELETE FROM reviews WHERE project = ? AND fingerprint = ?", (project, fingerprint))
            else:
                db.execute("INSERT OR REPLACE INTO reviews VALUES (?, ?, ?)", (project, fingerprint, status))

    def apply_reviews(self, result: ScanResult) -> None:
        """A decision made in an older scan also counts in the next scans."""
        with closing(self._connect()) as db:
            saved = dict(db.execute("SELECT fingerprint, status FROM reviews WHERE project = ?", (result.project,)))
        for finding in result.findings:
            finding.status = saved.get(finding.fingerprint, UNREVIEWED)

    # --- AI answers -----------------------------------------------------------------------
    def get_answer(self, key: str) -> dict | None:
        with closing(self._connect()) as db:
            row = db.execute("SELECT answer FROM ai_answers WHERE key = ?", (key,)).fetchone()
        return json.loads(row[0]) if row else None

    def save_answer(self, key: str, answer: dict) -> None:
        with closing(self._connect()) as db, db:
            db.execute("INSERT OR REPLACE INTO ai_answers VALUES (?, ?)", (key, json.dumps(answer)))


def severity_counts(result: ScanResult) -> tuple[int, int, int]:
    """High, Medium, Low, without dismissed findings and those that are probably safe."""
    counts = {"High": 0, "Medium": 0, "Low": 0}
    for finding in result.findings:
        if finding.status != DISMISSED and finding.evidence != LIKELY_FALSE:
            counts[finding.severity] += 1
    return counts["High"], counts["Medium"], counts["Low"]


def compare(old: ScanResult, new: ScanResult) -> tuple[set[str], list]:
    """Returns (fingerprints that are new, findings that are gone)."""
    before = {f.fingerprint for f in old.findings if f.evidence != LIKELY_FALSE}
    after = {f.fingerprint for f in new.findings if f.evidence != LIKELY_FALSE}
    return after - before, [f for f in old.findings if f.fingerprint in before - after]
