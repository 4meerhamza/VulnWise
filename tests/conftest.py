import json
import os
import sys
import threading
from http.server import HTTPServer
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "scripts"), str(ROOT / "tests")]
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")


@pytest.fixture(autouse=True)
def private_data_folder(tmp_path, monkeypatch):
    """Tests never touch the real history or settings of the person who runs them."""
    monkeypatch.setenv("VULNWISE_HOME", str(tmp_path / "home"))
    monkeypatch.delenv("VULNWISE_API_KEY", raising=False)
    monkeypatch.setenv("PYTHON_KEYRING_BACKEND", "keyring.backends.null.Keyring")


@pytest.fixture
def scan_code(tmp_path):
    """scan_code({"app.py": "..."}) writes the files and returns the scan result."""
    from vulnwise.core.scanner import ScanOptions, scan

    def run(files, semgrep=False):
        folder = tmp_path / "project"
        for name, text in files.items():
            path = folder / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8")
        return scan(folder, ScanOptions(use_semgrep=semgrep))
    return run


@pytest.fixture
def server():
    from fake_ai import ANSWER, FakeAI

    FakeAI.status, FakeAI.seen, FakeAI.text = 200, [], json.dumps(ANSWER)
    http = HTTPServer(("127.0.0.1", 0), FakeAI)
    threading.Thread(target=http.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{http.server_port}"
    http.shutdown()
    http.server_close()
