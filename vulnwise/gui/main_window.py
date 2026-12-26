from __future__ import annotations

from pathlib import Path

from PySide6.QtCore import Qt
from PySide6.QtGui import QGuiApplication, QKeySequence, QShortcut
from PySide6.QtWidgets import (QApplication, QCheckBox, QHBoxLayout, QMainWindow, QMessageBox, QPushButton,
                               QStackedWidget, QVBoxLayout, QWidget)

from .. import APP_NAME, __version__
from ..core.ai.providers import AIError, make_config
from ..core.models import Finding, ScanResult
from ..core.scanner import ScanOptions
from ..core.settings import Settings, load_key
from ..core.storage import Storage
from . import theme
from .history_page import HistoryPage
from .results_page import ResultsPage
from .scan_page import ScanPage
from .settings_page import SettingsPage
from .widgets import label
from .workers import AIWorker, ScanWorker, TaskWorker, semgrep_version

SCAN, RESULTS, HISTORY, SETTINGS = range(4)


class MainWindow(QMainWindow):
    def __init__(self, settings: Settings, storage: Storage):
        super().__init__()
        self.settings, self.storage = settings, storage
        self.scan_worker: ScanWorker | None = None
        self.ai_worker: AIWorker | None = None
        self.old_workers: list = []             # threads that are still ending
        self.agreed_hosts: set[str] = set()     # online AI services the user said yes to
        self.last_options: ScanOptions | None = None
        self.semgrep: str | None = None
        self.setWindowTitle(APP_NAME)
        self.resize(1200, 780)
        self.setMinimumSize(900, 600)

        self.scan_page = ScanPage(settings)
        self.results_page = ResultsPage(settings)
        self.history_page = HistoryPage(storage)
        self.settings_page = SettingsPage(settings)
        self.pages = QStackedWidget()
        for page in (self.scan_page, self.results_page, self.history_page, self.settings_page):
            self.pages.addWidget(page)

        rail = QWidget()
        rail.setObjectName("rail")
        rail.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
        rail.setFixedWidth(186)
        side = QVBoxLayout(rail)
        side.setContentsMargins(0, 22, 0, 16)
        side.setSpacing(2)
        name = label(APP_NAME, font=theme.sized_font(1.35, True), wrap=False)
        name.setContentsMargins(20, 0, 0, 16)
        side.addWidget(name)
        self.tabs: list[QPushButton] = []
        for index, title in enumerate(("Scan", "Results", "History", "Settings")):
            tab = QPushButton(title)
            tab.setCheckable(True)
            tab.setCursor(Qt.CursorShape.PointingHandCursor)
            tab.clicked.connect(lambda _=False, i=index: self.show_page(i))
            shortcut = QShortcut(QKeySequence(f"Ctrl+{index + 1}"), self)
            shortcut.activated.connect(lambda i=index: self.show_page(i))
            side.addWidget(tab)
            self.tabs.append(tab)
        side.addStretch(1)
        version = label(f"Version {__version__}", "soft", wrap=False)
        version.setContentsMargins(20, 0, 0, 0)
        side.addWidget(version)

        center = QWidget()
        layout = QHBoxLayout(center)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)
        layout.addWidget(rail)
        layout.addWidget(self.pages, 1)
        self.setCentralWidget(center)

        self.scan_page.start.connect(self.start_scan)
        self.scan_page.cancel.connect(self.cancel_scan)
        self.results_page.scan_again.connect(self.scan_again)
        self.results_page.go_to_scan.connect(lambda: self.show_page(SCAN))
        self.results_page.go_to_settings.connect(lambda: self.show_page(SETTINGS))
        self.results_page.explain.connect(self.start_ai)
        self.results_page.stop_ai.connect(self.stop_ai)
        self.results_page.reviewed.connect(self.save_review)
        self.history_page.open_scan.connect(self.open_scan)
        self.settings_page.changed.connect(self.settings_changed)
        QGuiApplication.styleHints().colorSchemeChanged.connect(lambda _: self.apply_theme())
        self.show_page(SCAN)

        self.scan_page.set_semgrep(None, False)
        self.look_for_semgrep = TaskWorker(semgrep_version)       # takes a moment, so not in the window's thread
        self.look_for_semgrep.succeeded.connect(self._semgrep_found)
        self.look_for_semgrep.start()

    def show_page(self, index: int) -> None:
        if index == HISTORY:
            self.history_page.refresh()
        self.pages.setCurrentIndex(index)
        for number, tab in enumerate(self.tabs):
            tab.setChecked(number == index)
        (self.results_page.list if index == RESULTS and self.results_page.result else self.tabs[index]).setFocus()

    def _semgrep_found(self, version: str | None) -> None:
        self.semgrep = version
        self.scan_page.set_semgrep(version, self.settings.use_semgrep)
        self.settings_page.set_semgrep(version)

    def settings_changed(self) -> None:
        self.apply_theme()
        self.scan_page.set_semgrep(self.semgrep, self.settings.use_semgrep)

    def apply_theme(self) -> None:
        theme.apply_theme(QApplication.instance(), self.settings.theme)
        self.results_page._update_ai_button()
        self.results_page.show_detail(keep_position=True)
        self.history_page.refresh()
        self.update()

    # --- scanning -------------------------------------------------------------------------------
    def start_scan(self, target: Path, options: ScanOptions) -> None:
        if self.scan_worker is not None:
            return
        self.last_options = options
        self.scan_page.set_running(True)
        self.show_page(SCAN)
        worker = ScanWorker(target, options, self.storage)
        worker.progress.connect(self.scan_page.show_progress)
        worker.succeeded.connect(self._scan_done)
        worker.failed.connect(self._scan_failed)
        worker.cancelled.connect(lambda: self._scan_failed("The scan was cancelled."))
        worker.finished.connect(self._scan_ended)
        self.scan_worker = worker
        worker.start()

    def cancel_scan(self) -> None:
        if self.scan_worker:
            self.scan_worker.stop()

    def _scan_ended(self) -> None:
        self.scan_worker = None
        self.scan_page.set_running(False) if self.scan_page.running.isVisibleTo(self.scan_page) else None

    def _scan_done(self, result: ScanResult) -> None:
        self.scan_page.set_running(False)
        if not result.files_scanned and not result.findings:
            self.scan_page.show_error(" ".join(result.notes))
            return
        self.show_result(result)

    def _scan_failed(self, text: str) -> None:
        self.scan_page.set_running(False)
        self.scan_page.show_error(text)

    def show_result(self, result: ScanResult) -> None:
        self.results_page.show_result(result, self.storage.previous_scan(result))
        self.show_page(RESULTS)

    def scan_again(self) -> None:
        result = self.results_page.result
        if result is None:
            return
        target = Path(result.project)
        self.scan_page.choose(target if target.exists() else None)
        if target.exists():
            self.start_scan(target, self.last_options or ScanOptions(
                use_semgrep=self.settings.use_semgrep, check_libraries=self.settings.check_libraries))
        else:
            self.show_page(SCAN)
            self.scan_page.show_error(f"{target} is no longer there. Choose the project again.")

    def open_scan(self, scan_id: int) -> None:
        result = self.storage.load_scan(scan_id)
        if result:
            self.show_result(result)

    def save_review(self, finding: Finding) -> None:
        result = self.results_page.result
        self.storage.set_review(result.project, finding.fingerprint, finding.status)
        self.storage.update_scan(result)

    # --- AI ---------------------------------------------------------------------------------------
    def start_ai(self, findings: list[Finding], fresh: bool) -> None:
        if not findings or (self.ai_worker and self.ai_worker.isRunning()):
            return
        s = self.settings
        try:
            config = make_config(s.ai_provider, s.ai_model, s.ai_url, load_key(s.ai_provider, s.ai_url))
        except AIError as error:
            for finding in findings[:1]:
                self.results_page.ai_failed(finding.fingerprint, str(error))
            return
        if not config.is_local and config.host not in self.agreed_hosts and not self._ask_to_send(config, len(findings)):
            return
        worker = AIWorker(findings, config, self.storage, fresh)
        worker.answered.connect(self.results_page.ai_answered)
        worker.failed.connect(self.results_page.ai_failed)
        worker.finished.connect(lambda w=worker: self._ai_ended(w))
        self.ai_worker = worker
        self.results_page.ai_started(findings)
        worker.start()

    def _ask_to_send(self, config, count: int) -> bool:
        host = config.host
        question = QMessageBox(self)
        question.setWindowTitle("Send code to an online AI?")
        question.setTextFormat(Qt.TextFormat.PlainText)
        question.setText(f"VulnWise will send code to {host}.")
        question.setInformativeText(
            f"For {'this finding' if count == 1 else f'each of these {count} findings'} it sends the lines around the "
            "problem, the path of the data and short functions on that path. Passwords and keys that VulnWise "
            "recognised are hidden first. Continue only if you may share this code."
            + ("" if config.is_encrypted else "\n\nThe address starts with http://, so the code is sent without encryption. Others in "
                                              "the same network could read it."))
        send = question.addButton("Send", QMessageBox.ButtonRole.AcceptRole)
        question.addButton("Cancel", QMessageBox.ButtonRole.RejectRole)
        remember = QCheckBox("Do not ask again until I close VulnWise")
        question.setCheckBox(remember)
        question.exec()
        if question.clickedButton() is not send:
            return False
        if remember.isChecked():
            self.agreed_hosts.add(host)
        return True

    def stop_ai(self) -> None:
        """Stop after the current request. Its answer still goes into the cache."""
        worker = self.ai_worker
        if worker is None:
            return
        worker.stop()
        worker.answered.disconnect()
        worker.failed.disconnect()
        self.old_workers.append(worker)
        self.ai_worker = None
        self.results_page.ai_ended()

    def _ai_ended(self, worker: AIWorker) -> None:
        if worker in self.old_workers:
            self.old_workers.remove(worker)
        if worker is self.ai_worker:
            self.ai_worker = None
            self.results_page.ai_ended()
        if self.results_page.result:
            self.storage.update_scan(self.results_page.result)

    # --- closing ------------------------------------------------------------------------------------
    def closeEvent(self, event) -> None:
        try:
            self.settings.save()
        except OSError:
            pass
        self.cancel_scan()
        self.hide()
        workers = [self.scan_worker, self.ai_worker, self.look_for_semgrep, self.settings_page.worker, *self.old_workers]
        for worker in workers:
            if worker is None:
                continue
            if hasattr(worker, "stop"):
                worker.stop()
            if not worker.wait(4000):          # for example a slow AI request
                worker.terminate()
                worker.wait(1000)
        super().closeEvent(event)
