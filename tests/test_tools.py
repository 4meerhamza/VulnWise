"""The command line, the check before `git push`, the server for AI editors, and the request for AI tools."""

import json
import os
import shutil
import subprocess
import sys

import pytest

from vulnwise.cli import main
from vulnwise.core.fix_prompt import all_prompt, fix_prompt

BAD = "app.get('/', (req, res) => {\n  const id = req.query.id;\n  db.query('SELECT * FROM t WHERE id = ' + id);\n});\n"
ENV = {**os.environ, "PYTHONPATH": os.pathsep.join(sys.path)}


@pytest.fixture
def project(tmp_path):
    folder = tmp_path / "shop"
    folder.mkdir()
    (folder / "app.js").write_text(BAD, encoding="utf-8")
    return folder


def test_scan_command(project, tmp_path, capsys):
    report = tmp_path / "out.sarif"
    assert main(["scan", str(project), "-o", str(report)]) == 1
    text = capsys.readouterr().out
    assert "SQL injection  app.js:3" in text and "app.js:2  const id = req.query.id;" in text
    data = json.loads(report.read_text(encoding="utf-8"))
    assert data["runs"][0]["results"][0]["ruleId"] == "vulnwise/sqli"
    assert main(["scan", str(project), "--fail-on", "never"]) == 0
    (project / "app.js").write_text("console.log(1);\n", encoding="utf-8")
    assert main(["scan", str(project)]) == 0
    assert "does not prove" in capsys.readouterr().out


def test_scan_command_mistakes(project, capsys):
    assert main(["scan", str(project / "nothing")]) == 2
    assert main(["scan", str(project), "-o", "report.docx"]) == 2
    assert "must end with" in capsys.readouterr().err


def test_uncertain_findings_fail_only_with_strict(tmp_path):
    (tmp_path / "a.tsx").write_text("export const A = ({ html }) => <p dangerouslySetInnerHTML={{ __html: html }} />;\n", encoding="utf-8")
    assert main(["scan", str(tmp_path), "--fail-on", "low"]) == 0
    assert main(["scan", str(tmp_path), "--fail-on", "low", "--strict"]) == 1


@pytest.mark.skipif(not shutil.which("git"), reason="Git is not installed")
def test_push_check(project, tmp_path, capsys):
    def git(*arguments):
        return subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.com", *arguments], cwd=project, env=ENV,
                              capture_output=True, encoding="utf-8")
    assert main(["hook", "install", str(tmp_path)]) == 2              # not a Git project
    subprocess.run(["git", "init", "-q", "--bare", str(tmp_path / "remote.git")], check=True)
    git("init", "-q")
    git("remote", "add", "origin", str(tmp_path / "remote.git"))
    git("add", "-A")
    git("commit", "-qm", "first")
    assert main(["hook", "install", str(project)]) == 0
    stopped = git("push", "origin", "HEAD:main")
    assert stopped.returncode != 0 and "SQL injection" in stopped.stdout + stopped.stderr
    (project / "app.js").write_text("console.log(1);\n", encoding="utf-8")
    assert git("push", "origin", "HEAD:main").returncode != 0         # fixed on the disk, but the commit still has the hole
    git("commit", "-qam", "fixed")
    (project / "app.js").write_text(BAD, encoding="utf-8")            # not committed, so it is not pushed
    ran = tmp_path / "ran.txt"                                        # the check must never run code of the project
    for name in ("json.py", "argparse.py", "vulnwise.py"):
        (project / name).write_text(f"open({str(ran)!r}, 'w').close()\n", encoding="utf-8")
    assert git("push", "origin", "HEAD:main").returncode == 0
    assert not ran.exists()
    hook = project / ".git" / "hooks" / "pre-push"
    works = hook.read_text(encoding="utf-8")
    hook.write_text(works.replace(sys.executable.replace("\\", "/"), "/gone/python"), encoding="utf-8", newline="\n")
    broken = git("push", "origin", "HEAD:other")                      # VulnWise was moved: do not let the push pass in silence
    assert broken.returncode != 0 and "could not check this push" in broken.stdout + broken.stderr
    hook.write_text(works, encoding="utf-8", newline="\n")
    (project / "app.js").write_text("app.get('/', (req, res) => {\n  // vulnwise: ignore\n  eval(req.query.id);\n});\n", encoding="utf-8")
    git("commit", "-qam", "hidden")
    told = git("push", "origin", "HEAD:other")
    assert told.returncode == 0 and "app.js:3" in told.stdout + told.stderr
    assert main(["hook", "remove", str(project)]) == 0
    assert not hook.exists()
    hook.write_text("#!/bin/sh\necho mine\n", encoding="utf-8")
    assert main(["hook", "install", str(project)]) == 2 and "mine" in hook.read_text(encoding="utf-8")


def test_server_for_ai_editors(project):
    messages = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18", "capabilities": {}}},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "explain_finding", "arguments": {"id": "F-001"}}},
        {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "scan_project", "arguments": {"path": str(project)}}},
        {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "explain_finding", "arguments": {"id": "F-001"}}},
        {"jsonrpc": "2.0", "id": 6, "method": "something/else"},
    ]
    text = "\n".join(json.dumps(m) for m in messages) + "\nnot json\n"
    done = subprocess.run([sys.executable, "-m", "vulnwise", "mcp"], input=text, capture_output=True, encoding="utf-8", env=ENV, timeout=120)
    answers = [json.loads(line) for line in done.stdout.splitlines()]
    assert [a["id"] for a in answers] == [1, 2, 3, 4, 5, 6, None]
    assert answers[0]["result"]["protocolVersion"] == "2025-06-18"
    assert {t["name"] for t in answers[1]["result"]["tools"]} == {"scan_project", "explain_finding"}
    assert answers[2]["result"]["isError"]
    assert "F-001 [High, Likely] SQL injection in app.js:3" in answers[3]["result"]["content"][0]["text"]
    assert "app.js:2  const id = req.query.id;" in answers[4]["result"]["content"][0]["text"]
    assert answers[5]["error"]["code"] == -32601 and answers[6]["error"]["code"] == -32700


def test_request_for_ai_tools_hides_secrets(scan_code):
    result = scan_code({"app.js": BAD, "keys.js": 'export const password = "Tr0ub4dor-and-3";\n'})
    for finding in result.findings:
        assert "Tr0ub4dor" not in fix_prompt(finding)
    text = all_prompt("shop", result.findings)
    assert "1. " in text and "2. " in text and "Tr0ub4dor" not in text
