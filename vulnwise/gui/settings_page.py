from __future__ import annotations

from PySide6.QtCore import QUrl, Signal
from PySide6.QtGui import QDesktopServices
from PySide6.QtWidgets import QCheckBox, QComboBox, QFormLayout, QLayout, QLineEdit, QScrollArea, QSizePolicy, QVBoxLayout, QWidget

from ..core.ai.providers import PROVIDERS, AIError, make_config
from ..core.engines.libraries import database
from ..core.paths import data_dir
from ..core.settings import Settings, load_key, save_key
from . import theme
from .widgets import box, button, label, restyle, row
from .workers import TaskWorker, list_ollama_models, test_connection

THEMES = {"system": "Same as the computer", "light": "Light", "dark": "Dark"}


class SettingsPage(QWidget):
    changed = Signal()

    def __init__(self, settings: Settings):
        super().__init__()
        self.settings = settings
        self.worker: TaskWorker | None = None
        self.setObjectName("page")
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        outer.addWidget(scroll)
        holder = QWidget()
        holder.setObjectName("page")
        scroll.setWidget(holder)
        around = QVBoxLayout(holder)
        around.setContentsMargins(40, 34, 40, 30)
        inside = QWidget()
        inside.setMaximumWidth(720)
        around.addWidget(inside)
        around.addStretch(1)
        page = QVBoxLayout(inside)
        page.setContentsMargins(0, 0, 0, 0)
        page.setSpacing(12)
        page.addWidget(label("Settings", font=theme.sized_font(1.8, True)))

        # --- AI ---
        page.addWidget(label("AI explanations", font=theme.sized_font(1.2, True)))
        page.addWidget(label("The scanner finds problems without AI. The AI only explains them and suggests fixes. "
                             "It gets a few lines of code around one finding, never whole projects, and secrets are "
                             "hidden first.", "soft"))
        self.provider = QComboBox()
        for name, provider in PROVIDERS.items():
            self.provider.addItem(provider.title, name)
        self.url = QLineEdit()
        self.url.textChanged.connect(self._show_key)
        self.model = QComboBox()
        self.model.setEditable(True)
        self.find_models = button("Find my models")
        self.find_models.clicked.connect(self._find_models)
        self.key = QLineEdit()
        self.key.setEchoMode(QLineEdit.EchoMode.Password)
        self.key_page = button("Get a key", "link")
        self.key_page.clicked.connect(self._open_page)
        self.form = QFormLayout()
        self.form.setHorizontalSpacing(18)
        self.form.setVerticalSpacing(10)
        self.form.setFieldGrowthPolicy(QFormLayout.FieldGrowthPolicy.ExpandingFieldsGrow)
        self.model_row = self._field(self.model, self.find_models)
        self.key_row = self._field(self.key, self.key_page)
        self.form.addRow(self._title("Service"), self.provider)
        self.form.addRow(self._title("Address"), self.url)
        self.form.addRow(self._title("Model"), self.model_row)
        self.form.addRow(self._title("API key"), self.key_row)
        page.addLayout(self.form)
        self.note = label("", "soft")
        page.addWidget(self.note)
        self.test = button("Test connection")
        self.test.clicked.connect(self._test)
        self.test_row = QWidget()
        test_line = row(self.test, stretch_last=True)
        test_line.setContentsMargins(0, 0, 0, 0)
        self.test_row.setLayout(test_line)
        page.addWidget(self.test_row)

        # --- Libraries ---
        page.addSpacing(10)
        page.addWidget(label("Libraries", font=theme.sized_font(1.2, True)))
        page.addWidget(label("VulnWise compares the libraries of a project with a list of known security holes. The list is part of the "
                             f"app (from {database()['date'] or 'an unknown date'}), so nothing about your project leaves this computer.", "soft"))
        self.check_libraries = QCheckBox("Check libraries for known security holes")
        self.check_libraries.setChecked(settings.check_libraries)
        page.addWidget(self.check_libraries)

        # --- Semgrep ---
        page.addSpacing(10)
        page.addWidget(label("Semgrep", font=theme.sized_font(1.2, True)))
        self.semgrep_text = label("Looking for Semgrep", select=True)
        page.addWidget(self.semgrep_text)
        self.use_semgrep = QCheckBox("Ask Semgrep for a second opinion")
        self.use_semgrep.setChecked(settings.use_semgrep)
        page.addWidget(self.use_semgrep)

        # --- Look and data ---
        page.addSpacing(10)
        page.addWidget(label("Appearance", font=theme.sized_font(1.2, True)))
        self.theme = QComboBox()
        for name, title in THEMES.items():
            self.theme.addItem(title, name)
        self.theme.setCurrentIndex(max(0, self.theme.findData(settings.theme)))
        look = QFormLayout()
        look.setHorizontalSpacing(18)
        look.addRow(self._title("Colours"), self.theme)
        page.addLayout(look)
        page.addSpacing(6)
        self.save_button = button("Save settings", "main")
        self.save_button.clicked.connect(self.save)
        folder = button("Open data folder", "link")
        folder.clicked.connect(lambda: QDesktopServices.openUrl(QUrl.fromLocalFile(str(data_dir()))))
        page.addLayout(row(self.save_button, folder, spacing=18, stretch_last=True))
        self.answer = label("", select=True)
        self.answer_box = box("notice", self.answer)
        self.answer_box.hide()
        page.addWidget(self.answer_box)

        self.provider.setCurrentIndex(max(0, self.provider.findData(settings.ai_provider)))
        self.provider.currentIndexChanged.connect(self._provider_changed)
        self._provider_changed(first=True)

    @staticmethod
    def _title(text: str) -> QWidget:
        """The name of a field, in the middle of the field's height."""
        item = label(text, wrap=False)
        item.setMinimumHeight(QLineEdit().sizeHint().height())
        return item

    @staticmethod
    def _field(field: QWidget, action: QWidget) -> QWidget:
        """An input with a button beside it. The row can never be lower than what is inside: on Windows, the form
        otherwise gives a row that was hidden at first too little height and cuts the input at the bottom."""
        holder = QWidget()
        line = row(field, action)
        line.setContentsMargins(0, 0, 0, 0)
        line.setStretch(0, 1)
        line.setSizeConstraint(QLayout.SizeConstraint.SetMinimumSize)
        holder.setLayout(line)
        holder.setSizePolicy(QSizePolicy.Policy.Preferred, QSizePolicy.Policy.Fixed)
        return holder

    def _name(self) -> str:
        return self.provider.currentData()

    def _provider_changed(self, _index=0, first: bool = False) -> None:
        name, known = self._name(), PROVIDERS[self._name()]
        saved = first or name == self.settings.ai_provider
        self.form.setRowVisible(self.url, name in ("ollama", "custom"))
        self.form.setRowVisible(self.model_row, name != "off")
        self.form.setRowVisible(self.key_row, known.needs_key or name == "custom")
        self.url.setText(self.settings.ai_url if saved and self.settings.ai_url else known.url)
        self.model.clear()
        self.model.setEditText(self.settings.ai_model if saved and self.settings.ai_model else known.model)
        self.key.setText("")
        self._show_key()
        self.find_models.setVisible(name == "ollama")
        self.key_page.setVisible(bool(known.key_page) and known.needs_key)
        self.note.setText(known.note)
        self.note.setVisible(bool(known.note))
        self.test_row.setVisible(name != "off")
        self.answer_box.hide()

    def _show_key(self, _text: str = "") -> None:
        """With "Other server", every server has its own key, so this also changes with the address."""
        if hasattr(self, "key"):
            self.key.setPlaceholderText("Saved. Type here to replace it" if load_key(self._name(), self.url.text()) else "Paste your key here")

    def set_semgrep(self, version: str | None) -> None:
        self.semgrep_text.setText(
            f"Semgrep {version} is installed. VulnWise works without it. With it, a scan takes longer and a second engine looks at the code."
            if version else
            "VulnWise works without Semgrep. If you want a second engine to look at the code, install Python, run this command and start "
            "VulnWise again:\n\npip install semgrep")

    # --- actions ----------------------------------------------------------------------------
    def _config(self):
        return make_config(self._name(), self.model.currentText(), self.url.text(),
                           self.key.text() or load_key(self._name(), self.url.text()))

    def save(self) -> None:
        s, name = self.settings, self._name()
        note = "Settings saved."
        if name != "off":
            try:
                self._config()
            except AIError as error:
                self._say(str(error), problem=True)
                return
            if self.key.text():
                if not save_key(name, self.key.text().strip(), self.url.text()):
                    note += (" This computer has no password store that VulnWise can use, so the key is kept only until "
                             "you close the app.")
                self.key.clear()
        s.ai_provider = name
        s.ai_model = self.model.currentText().strip() if name != "off" else ""
        s.ai_url = self.url.text().strip() if name in ("ollama", "custom") else ""
        s.use_semgrep = self.use_semgrep.isChecked()
        s.check_libraries = self.check_libraries.isChecked()
        s.theme = self.theme.currentData()
        try:
            s.save()
        except OSError as error:
            self._say(f"The settings could not be saved: {error.strerror or error}", problem=True)
            return
        self.changed.emit()
        self._provider_changed()
        self._say(note)

    def _say(self, text: str, problem: bool = False) -> None:
        self.answer.setText(text)
        self.answer_box.setObjectName("warning" if problem else "notice")
        restyle(self.answer_box)
        self.answer_box.show()

    def _run(self, function, done, busy: str) -> None:
        if self.worker and self.worker.isRunning():
            return
        self._say(busy)
        self.test.setEnabled(False)
        self.find_models.setEnabled(False)
        self.worker = TaskWorker(function)
        self.worker.succeeded.connect(done)
        self.worker.failed.connect(lambda text: self._say(text, problem=True))
        self.worker.finished.connect(lambda: (self.test.setEnabled(True), self.find_models.setEnabled(True)))
        self.worker.start()

    def _test(self) -> None:
        try:
            config = self._config()
        except AIError as error:
            self._say(str(error), problem=True)
            return
        self._run(lambda: test_connection(config), self._say, "Testing. A local model may need a minute to start.")

    def _find_models(self) -> None:
        url = self.url.text()
        self._run(lambda: list_ollama_models(url), self._show_models, "Asking Ollama")

    def _show_models(self, models: list[str]) -> None:
        if not models:
            self._say("Ollama is running, but no model is downloaded yet. Run this command: "
                      f"ollama pull {PROVIDERS['ollama'].model}", problem=True)
            return
        current = self.model.currentText()
        self.model.clear()
        self.model.addItems(models)
        if current in models:
            self.model.setCurrentText(current)
        self._say("Found " + ", ".join(models) + ". Choose one and save the settings.")

    def _open_page(self) -> None:
        QDesktopServices.openUrl(QUrl(PROVIDERS[self._name()].key_page))
