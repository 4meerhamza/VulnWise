import stat
import zipfile

import pytest

from vulnwise.core import collector
from vulnwise.core.engines.semgrep_engine import Cancelled, find_semgrep
from vulnwise.core.models import LIKELY, LIKELY_FALSE, POTENTIAL
from vulnwise.core.scanner import ScanOptions, scan

HEAD = "from flask import Flask, request, abort\nimport os, sqlite3\napp = Flask(__name__)\n"


def only(result, vuln):
    found = [f for f in result.findings if f.vuln_id == vuln]
    assert len(found) == 1, found
    return found[0]


def test_path_crosses_files(scan_code):
    result = scan_code({
        "app.py": HEAD + "from db import find\n@app.route('/u')\ndef u():\n    return {'r': find(request.args['n'])}\n",
        "db.py": "import sqlite3\ndef find(name):\n    q = 'SELECT * FROM users WHERE n=' + name\n"
                 "    return sqlite3.connect('x').execute(q).fetchall()\n"})
    finding = only(result, "sqli")
    assert (finding.file, finding.line, finding.evidence) == ("db.py", 4, LIKELY)
    assert [(s.file, s.line) for s in finding.steps] == [("app.py", 7), ("db.py", 3), ("db.py", 4)]


def test_evidence_levels(scan_code):
    code = HEAD + """
@app.route('/a')
def a():
    os.system('echo ' + request.args['x'])

@app.route('/b')
def b():
    x = request.args['x']
    if x.startswith('ok'):
        os.system('echo ' + x)

@app.route('/c')
def c():
    x = request.args['x']
    if x not in ('one', 'two'):
        abort(400)
    os.system('echo ' + x)
"""
    levels = [f.evidence for f in sorted(scan_code({"app.py": code}).findings, key=lambda f: f.line)
              if f.vuln_id == "cmdi"]
    assert levels == [LIKELY, POTENTIAL, LIKELY_FALSE]


def test_secret_is_hidden_everywhere(scan_code):
    result = scan_code({"config.py": "x = 1\nDB_PASSWORD = 'S3cr3t-Value-77'\neval(x)\n"})
    assert only(result, "secret")
    assert "S3cr3t-Value-77" not in str(result.to_dict())


def test_ignore_comment(scan_code):
    code = "def f(x):\n    eval(x)  # vulnwise: ignore - only used in tests\n    exec(x)\n"
    result = scan_code({"a.py": code})
    assert result.ignored == 1
    assert [f.line for f in result.findings] == [3]


def test_fingerprint_survives_moved_lines(scan_code):
    first = scan_code({"a.py": "def f(x):\n    eval(x)\n"}).findings[0]
    second = scan_code({"a.py": "import os\n\n\ndef f(x):\n    eval(x)\n"}).findings[0]
    assert first.line != second.line
    assert first.fingerprint == second.fingerprint


def test_broken_and_strange_files_do_not_stop_the_scan(scan_code):
    result = scan_code({
        "broken.py": "def f(:\n", "empty.py": "", "nul.py": "a = '\0'\n",
        "deep.py": "x = " + "(" * 500 + "1" + ")" * 500,
        "bomb.py": "def f():\n    a = 'x' * 10**9\n    b = a * 10**9\n    c = [b] * 10**9\n    return c\n",
        "grow.py": "def f(a):\n" + "    a = a + a\n" * 60 + "    return a\n",
        "nest.py": "def f(a):\n" + "    a = [a, a]\n" * 60 + "    return a\n",
        "loop.py": "def a(x):\n    return b(x)\ndef b(x):\n    return a(x)\n",
        "good.py": "def f(x):\n    eval(x)\n"})
    assert any(f.file == "good.py" for f in result.findings)
    assert any("broken syntax" in note for note in result.notes)


def test_skipped_folders_and_links(tmp_path):
    (tmp_path / "secret.py").write_text("eval(input())", encoding="utf-8")
    project = tmp_path / "p"
    for folder in ("node_modules/x", "venv/lib", ".git"):
        (project / folder).mkdir(parents=True)
        (project / folder / "a.py").write_text("eval(input())", encoding="utf-8")
    (project / "venv" / "pyvenv.cfg").write_text("home = /usr/bin", encoding="utf-8")
    (project / "ok.py").write_text("print(1)", encoding="utf-8")
    try:
        (project / "link.py").symlink_to(tmp_path / "secret.py")
    except OSError:
        pass                                  # Windows without developer mode
    assert [f.rel for f in collector.collect(project, {"Python"}).files] == ["ok.py"]


def test_cancel(tmp_path):
    (tmp_path / "a.py").write_text("print(1)", encoding="utf-8")
    with pytest.raises(Cancelled):
        scan(tmp_path, ScanOptions(use_semgrep=False), should_stop=lambda: True)


# --- ZIP files that attack the scanner ----------------------------------------------------
def make_zip(path, entries):
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as bundle:
        for name, data, mode in entries:
            entry = zipfile.ZipInfo(name)
            entry.compress_type = zipfile.ZIP_DEFLATED
            if mode:
                entry.external_attr = mode << 16
            bundle.writestr(entry, data)
    return path


@pytest.mark.parametrize("name", ["../evil.py", "a/../../evil.py", "/etc/evil.py", "..\\evil.py", "C:\\evil.py"])
def test_zip_slip(tmp_path, name):
    archive = make_zip(tmp_path / "x.zip", [(name, "print(1)", 0)])
    with pytest.raises(collector.UnsafeArchive):
        scan(archive, ScanOptions(use_semgrep=False))
    assert not list(tmp_path.rglob("evil.py"))


def test_zip_link(tmp_path):
    archive = make_zip(tmp_path / "x.zip", [("a.py", "/etc/passwd", stat.S_IFLNK | 0o777)])
    with pytest.raises(collector.UnsafeArchive, match="link"):
        scan(archive)


def test_zip_bomb(tmp_path):
    archive = make_zip(tmp_path / "x.zip", [("a.py", b"0" * 60_000_000, 0)])
    with pytest.raises(collector.UnsafeArchive, match="bomb"):
        scan(archive)


def test_damaged_zip(tmp_path):
    (tmp_path / "x.zip").write_bytes(b"PK\x03\x04 not a real zip")
    with pytest.raises(collector.UnsafeArchive):
        scan(tmp_path / "x.zip")


def test_normal_zip(tmp_path):
    archive = make_zip(tmp_path / "shop.zip", [("shop/a.py", "def f(x):\n    eval(x)\n", 0),
                                               ("shop/node_modules/b.py", "eval(input())", 0)])
    result = scan(archive, ScanOptions(use_semgrep=False))
    assert result.name == "shop"
    assert [(f.file, f.line) for f in result.findings] == [("shop/a.py", 2)]


# --- Semgrep ----------------------------------------------------------------------------------
@pytest.mark.skipif(not find_semgrep(), reason="Semgrep is not installed")
def test_semgrep_path_and_project_cannot_switch_it_off(scan_code):
    result = scan_code({
        ".semgrepignore": "*\n",
        "src/app.js": "app.get('/', (req, res) => {\n  const name = req.query.name;\n"
                        "  const sql = 'SELECT * FROM t WHERE n=' + name;\n  db.query(sql); // nosemgrep\n});\n"},
        semgrep=True)
    finding = only(result, "sqli")
    assert finding.engines == ["VulnWise analyzer", "Semgrep"]
    assert [s.line for s in finding.steps] == [2, 3, 4]


def test_semgrep_is_not_needed(scan_code, monkeypatch):
    monkeypatch.setattr("vulnwise.core.scanner.find_semgrep", lambda: None)
    result = scan_code({"a.js": "app.get('/', (req, res) => eval(req.query.x));\n"}, semgrep=True)
    assert only(result, "codei").evidence == LIKELY
    assert any("Semgrep is not installed" in note for note in result.notes)
