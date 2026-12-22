from __future__ import annotations

from pathlib import Path

from PySide6.QtCore import Signal
from PySide6.QtWidgets import QCheckBox, QFileDialog, QProgressBar, QVBoxLayout, QWidget

from ..core.collector import LANGUAGES
from ..core.scanner import ScanOptions
from . import theme
from .widgets import DropArea, box, button, clear_layout, label, row, usable_target

NAMES = {"Python": "Python", "JavaScript": "JavaScript and TypeScript", "PHP": "PHP"}


class ScanPage(QWidget):
    start = Signal(object, object)          # Path, ScanOptions
    cancel = Signal()

    def __init__(self, settings):
        super().__init__()
        self.settings = settings
        self.target: Path | None = None
        self.setObjectName("page")
        outer = QVBoxLayout(self)
        outer.setContentsMargins(40, 34, 40, 30)
        holder = QWidget()
        holder.setMaximumWidth(760)
        page = QVBoxLayout(holder)
        page.setContentsMargins(0, 0, 0, 0)
        page.setSpacing(14)
        outer.addWidget(holder)
        outer.addStretch(1)

        page.addWidget(label("Scan a project", font=theme.sized_font(1.8, True)))
        page.addWidget(label("VulnWise reads the source code of a web app and shows where untrusted data reaches "
                             "dangerous code. It never runs the code it reads.", "soft"))

        self.drop = DropArea()
        self.drop.dropped.connect(lambda path: self.choose(Path(path)))
        self.drop.refused.connect(self.show_error)
        page.addWidget(self.drop)

        self.checks = {}
        for language in LANGUAGES:
            check = QCheckBox(NAMES[language])
            check.setChecked(True)
            check.toggled.connect(self._update_start)
            self.checks[language] = check
        page.addLayout(row(label("Languages", wrap=False), *self.checks.values(), spacing=18, stretch_last=True))

        self.extras = label("", "soft")
        page.addWidget(self.extras)

        self.start_button = button("Start scan", "main")
        self.start_button.setMinimumHeight(38)
        self.start_button.clicked.connect(self._start)
        self.actions = QWidget()
        actions = row(self.start_button, stretch_last=True)
        actions.setContentsMargins(0, 0, 0, 0)
        self.actions.setLayout(actions)
        page.addWidget(self.actions)

        self.stage = label("")
        self.bar = QProgressBar()
        self.bar.setTextVisible(False)
        self.bar.setAccessibleName("Scan progress")
        self.cancel_button = button("Cancel scan")
        self.cancel_button.clicked.connect(self._cancel)
        self.running = box("box", self.stage, self.bar, spacing=10)
        self.running.layout().addLayout(row(self.cancel_button, stretch_last=True))
        self.running.hide()
        page.addWidget(self.running)

        self.message = label("")
        self.message_box = box("warning", self.message)
        self.message_box.hide()
        page.addWidget(self.message_box)
        page.addWidget(label("Scan only code that you own or have permission to test.", "soft"))
        self.choose(None)

    # --- choosing what to scan ------------------------------------------------------------
    def choose(self, target: Path | None) -> None:
        if target is not None and not (target.exists() and usable_target(target)):
            self.show_error(f"{target} cannot be scanned. Choose a folder, a ZIP file or a source file.")
            return
        self.target = target
        self.message_box.hide()
        clear_layout(self.drop.content)
        self.drop.set_filled(target is not None)
        folder = button("Choose folder")
        folder.clicked.connect(self.pick_folder)
        file = button("Choose ZIP or file")
        file.clicked.connect(self.pick_file)
        content = self.drop.content
        content.addStretch(1)
        if target is None:
            content.addWidget(label("Drop a project folder or ZIP file here", font=theme.sized_font(1.25, True)))
            content.addWidget(label("Projects from VS Code, Cursor or any other tool work. Folders such as node_modules are skipped.", "soft"))
        else:
            content.addWidget(label(target.name or str(target), font=theme.sized_font(1.25, True)))
            content.addWidget(label(str(target), "soft", select=True))
        content.addSpacing(6)
        content.addLayout(row(folder, file, stretch_last=True))
        content.addStretch(1)
        self._update_start()

    def pick_folder(self) -> None:
        chosen = QFileDialog.getExistingDirectory(self, "Choose a project folder", self.settings.last_folder)
        if chosen:
            self.settings.last_folder = str(Path(chosen).parent)
            self.choose(Path(chosen))

    def pick_file(self) -> None:
        chosen, _ = QFileDialog.getOpenFileName(
            self, "Choose a ZIP or source file", self.settings.last_folder,
            "Projects and source files (*.zip *.py *.js *.jsx *.mjs *.cjs *.ts *.tsx *.vue *.svelte *.html *.php)")
        if chosen:
            self.settings.last_folder = str(Path(chosen).parent)
            self.choose(Path(chosen))

    def _update_start(self) -> None:
        if hasattr(self, "start_button"):
            ready = self.target is not None and any(c.isChecked() for c in self.checks.values())
            self.start_button.setEnabled(ready)

    # --- state ------------------------------------------------------------------------------
    def set_semgrep(self, version: str | None, enabled: bool) -> None:
        text = "Also checks leaked keys, .env files, Supabase and Firebase rules"
        text += ", and your libraries." if self.settings.check_libraries else "."
        if enabled:
            text += f" Semgrep {version} gives a second opinion." if version else " Semgrep was not found, Settings shows how to add it."
        self.extras.setText(text)

    def _start(self) -> None:
        if self.target is None:
            return
        languages = {name for name, check in self.checks.items() if check.isChecked()}
        self.start.emit(self.target, ScanOptions(
            languages=languages, use_semgrep=self.settings.use_semgrep, check_libraries=self.settings.check_libraries))

    def set_running(self, running: bool) -> None:
        self.running.setVisible(running)
        self.actions.setVisible(not running)
        self.drop.setEnabled(not running)
        for check in self.checks.values():
            check.setEnabled(not running)
        if running:
            self.message_box.hide()
            self.cancel_button.setEnabled(True)
            self.show_progress(0, "Starting")

    def show_progress(self, percent: int, text: str) -> None:
        self.bar.setValue(percent)
        self.stage.setText(text)

    def _cancel(self) -> None:
        self.cancel_button.setEnabled(False)
        self.stage.setText("Stopping")
        self.cancel.emit()

    def show_error(self, text: str) -> None:
        self.message.setText(text)
        self.message_box.show()
