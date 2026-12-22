import json
import os
import time
from pathlib import Path

import pytest

pytest.importorskip("PySide6")
from fake_ai import ANSWER, FakeAI  # noqa: E402
from PySide6.QtWidgets import (QApplication, QCheckBox, QComboBox, QLabel, QLineEdit, QMessageBox,  # noqa: E402
                               QPushButton)

from vulnwise.core.models import DISMISSED, VERIFIED  # noqa: E402
from vulnwise.core.settings import Settings  # noqa: E402
from vulnwise.core.storage import Storage  # noqa: E402
from vulnwise.gui import theme  # noqa: E402
from vulnwise.gui.main_window import HISTORY, RESULTS, SCAN, SETTINGS, MainWindow  # noqa: E402


DEMO = Path(__file__).parent / "demo_shop"


@pytest.fixture(scope="session")
def app():
    application = QApplication.instance() or QApplication([])
    application.setStyle("Fusion")
    return application


def wait(app, condition, seconds=60):
    end = time.monotonic() + seconds
    while not condition():
        assert time.monotonic() < end, "the window did not get there in time"
        app.processEvents()
        time.sleep(0.005)


@pytest.fixture
def window(app):
    settings = Settings(use_semgrep=False)
    theme.apply_theme(app, "light")
    win = MainWindow(settings, Storage())
    win.show()
    yield win
    win.close()
    app.processEvents()


def texts(widget):
    return "\n".join(item.text() for item in widget.findChildren(QLabel))


def scan_folder(app, window, folder):
    window.scan_page.choose(folder)
    assert window.scan_page.start_button.isEnabled()
    window.scan_page.start_button.click()
    wait(app, lambda: window.scan_worker is None and window.pages.currentIndex() == RESULTS)
    return window.results_page


def test_from_scan_to_history(app, window):
    assert not window.scan_page.start_button.isEnabled()
    scan_folder(app, window, DEMO)
    page = window.results_page
    assert page.list.count() > 10
    for row in range(page.list.count()):           # every detail page can be shown
        page.list.setCurrentRow(row)
        app.processEvents()
        assert "How to fix it" in texts(page.scroll)
    page.search.setText("sql store")
    assert page.list.count() == 1
    assert "Passed to <code>search</code> as <code>term</code>" in texts(page.scroll)
    page.search.setText("nothing like this")
    assert "Nothing matches" in texts(page.scroll)
    page.search.clear()
    before = page.list.count()
    page.chips["High"].click()
    assert page.list.count() < before
    window.show_page(HISTORY)
    assert window.history_page.table.rowCount() == 1
    window.history_page.open_button.click()
    assert window.pages.currentIndex() == RESULTS and page.list.count() == before


def test_decision_is_kept_in_the_next_scan(app, window, tmp_path):
    folder = tmp_path / "p"
    folder.mkdir()
    (folder / "a.py").write_text("def f(x):\n    eval(x)\n    exec(x)\n", encoding="utf-8")
    page = scan_folder(app, window, folder)
    first = page.current
    page._review(first, DISMISSED)
    assert page.list.count() == 1 and page.current is not first
    page._review(page.current, VERIFIED)
    assert page.list.count() == 1
    window.results_page.scan_again.emit()
    wait(app, lambda: window.scan_worker is None and window.pages.currentIndex() == RESULTS)
    assert sorted(f.status for f in page.result.findings) == [DISMISSED, VERIFIED]
    assert "0 new" in page.summary.text()


def test_html_in_code_is_shown_as_text(app, window, tmp_path):
    folder = tmp_path / "p"
    folder.mkdir()
    (folder / ("x.py" if os.name == "nt" else "<b>x<b>.py")).write_text(
        "from flask import request\ndef f():\n    a = request.args['<img src=http://evil.example/x.png>']\n    eval(a)\n")
    page = scan_folder(app, window, folder)
    for item in page.scroll.findChildren(QLabel):
        if "evil.example" in item.text():
            assert item.textFormat() == item.textFormat().PlainText or "&lt;img" in item.text()


def test_problems_are_explained(app, window, tmp_path):
    (tmp_path / "bad.zip").write_bytes(b"nonsense")
    window.scan_page.choose(tmp_path / "bad.zip")
    window.scan_page.start_button.click()
    wait(app, lambda: window.scan_worker is None)
    assert "could not be opened" in window.scan_page.message.text()
    assert window.pages.currentIndex() == SCAN and window.scan_page.message_box.isVisible()
    empty = tmp_path / "empty"
    empty.mkdir()
    window.scan_page.choose(empty)
    window.scan_page.start_button.click()
    wait(app, lambda: window.scan_worker is None)
    assert "No Python, JavaScript or PHP files" in window.scan_page.message.text()
    window.scan_page.choose(tmp_path / "missing")
    assert "cannot be scanned" in window.scan_page.message.text()


def test_ai_with_local_model(app, window, server):
    scan_folder(app, window, DEMO)
    page = window.results_page
    assert "AI is switched off" in texts(page.scroll)
    s = window.settings
    s.ai_provider, s.ai_model, s.ai_url = "ollama", "big:9b", server
    page.show_detail()
    page.explain.emit([page.current], False)
    assert "The AI is reading" in texts(page.scroll)
    wait(app, lambda: page.current.ai is not None and window.ai_worker is None)
    assert ANSWER["explanation"] in texts(page.scroll)
    page._explain_all()
    wait(app, lambda: window.ai_worker is None and all(page.list.item(i).data(256).ai for i in range(page.list.count())))
    saved = Storage().load_scan(page.result.scan_id)
    assert sum(bool(f.ai) for f in saved.findings) == page.list.count()
    FakeAI.status = 404
    page.explain.emit([page.current], True)
    wait(app, lambda: window.ai_worker is None)
    assert page.problems, json.dumps(page.problems)


def test_nothing_is_sent_online_without_a_yes(app, window, monkeypatch):
    scan_folder(app, window, DEMO)
    s = window.settings
    s.ai_provider, s.ai_model, s.ai_url = "custom", "m", "https://ai.example/v1"
    asked = []
    monkeypatch.setattr(QMessageBox, "exec", lambda box: asked.append(box.text()))       # closed without "Send"
    window.results_page.explain.emit([window.results_page.current], False)
    assert asked == ["VulnWise will send code to ai.example."]
    assert window.ai_worker is None


def test_settings_page(app, window):
    page = window.settings_page
    page.provider.setCurrentIndex(page.provider.findData("gemini"))
    page.save()
    assert "needs an API key" in page.answer.text() and window.settings.ai_provider == "off"
    page.provider.setCurrentIndex(page.provider.findData("ollama"))
    page.theme.setCurrentIndex(page.theme.findData("dark"))
    page.save()
    assert Settings.load().ai_provider == "ollama" and Settings.load().theme == "dark"


def test_cancel(app, window, tmp_path):
    folder = tmp_path / "big"
    folder.mkdir()
    for number in range(150):
        (folder / f"m{number}.py").write_text("\n".join(f"def f{i}(x):\n    return g{i}(x + 'a')" for i in range(120)), encoding="utf-8")
    window.scan_page.choose(folder)
    window.scan_page.start_button.click()
    window.scan_page.cancel_button.click()
    wait(app, lambda: window.scan_worker is None)
    assert "cancelled" in window.scan_page.message.text()
    assert Storage().list_scans() == []


def test_kinds_and_requests_for_an_ai_editor(app, window, tmp_path):
    folder = tmp_path / "site"
    folder.mkdir()
    (folder / "app.js").write_text("app.get('/', (req, res) => eval(req.query.x));\nconst password = 'Tr0ub4dor-and-3';\n", encoding="utf-8")
    page = scan_folder(app, window, folder)
    assert page.list.count() == 2
    page.kind.setCurrentText("Keys and passwords")
    assert page.list.count() == 1
    page.kind.setCurrentText("Libraries")
    assert page.list.count() == 0 and "Nothing matches" in texts(page.scroll)
    page.kind.setCurrentText("Code")
    button, = [b for b in page.scroll.findChildren(QPushButton) if b.text() == "Copy fix request"]
    button.click()
    assert "Code injection (CWE-94)" in QApplication.clipboard().text()
    page.kind.setCurrentIndex(0)
    page.copy_all()
    copied = QApplication.clipboard().text()
    assert "1. " in copied and "2. " in copied and "Tr0ub4dor" not in copied


def test_a_folder_with_only_settings_files(app, window, tmp_path):
    folder = tmp_path / "data"
    folder.mkdir()
    (folder / "firestore.rules").write_text("allow read, write: if true;\n", encoding="utf-8")
    page = scan_folder(app, window, folder)
    assert page.list.count() == 1 and "settings files" in page.summary.text()


@pytest.mark.parametrize("service", ["off", "ollama", "gemini", "custom"])
def test_no_field_in_the_settings_is_cut_off(app, window, service):
    window.show_page(SETTINGS)
    page = window.settings_page
    page.provider.setCurrentIndex(page.provider.findData(service))
    for _ in range(20):
        app.processEvents()
    fields = [w for kind in (QComboBox, QLineEdit, QPushButton, QCheckBox) for w in page.findChildren(kind) if w.isVisible()]
    assert len(fields) >= 5
    for field in fields:
        assert field.height() >= field.minimumSizeHint().height(), field
        assert field.parentWidget().rect().contains(field.geometry()), field
