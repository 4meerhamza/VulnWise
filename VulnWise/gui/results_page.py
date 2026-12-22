from __future__ import annotations

from pathlib import Path

from PySide6.QtCore import QRect, QSize, Qt, QUrl, Signal
from PySide6.QtGui import QDesktopServices, QFontMetrics, QGuiApplication, QPainter
from PySide6.QtWidgets import (QComboBox, QFileDialog, QHBoxLayout, QLineEdit, QListWidget, QListWidgetItem, QMenu,
                               QScrollArea, QSizePolicy, QSplitter, QStackedWidget, QStyle, QStyledItemDelegate, QVBoxLayout,
                               QWidget)

from ..core.ai.providers import PROVIDERS
from ..core.catalog import CATALOG, advice
from ..core.fix_prompt import all_prompt, fix_prompt
from ..core.models import DISMISSED, LIKELY_FALSE, UNREVIEWED, VERIFIED, Finding, ScanResult
from ..core.reports import FORMATS, save_report
from ..core.storage import compare
from . import theme
from .widgets import CodeView, Trace, box, button, clear_layout, label, marked_label, restyle, row

ROLE = Qt.ItemDataRole.UserRole
VIEWS = {
    "To look at": lambda f: f.status != DISMISSED and f.evidence != LIKELY_FALSE,
    "Likely only": lambda f: f.status != DISMISSED and f.evidence == "Likely",
    "Verified by me": lambda f: f.status == VERIFIED,
    "Dismissed by me": lambda f: f.status == DISMISSED,
    "Probably safe": lambda f: f.evidence == LIKELY_FALSE and f.status != DISMISSED,
    "Everything": lambda f: True,
}
KINDS = {
    "All kinds": lambda v: True,
    "Code": lambda v: v not in ("secret", "envfile", "exposed", "library", "rls", "rules"),
    "Keys and passwords": lambda v: v in ("secret", "envfile", "exposed"),
    "Database rules": lambda v: v in ("rls", "rules"),
    "Libraries": lambda v: v == "library",
}
OPINION = {"true_positive": "The AI thinks this is a real problem.",
           "false_positive": "The AI thinks this is a false alarm.", "unsure": "The AI is not sure."}
EVIDENCE_HELP = {
    "Likely": "The scanner found clear evidence: the whole path of the data, or a risky setting.",
    "Potential": "The code looks risky, but the scanner cannot prove it. Please check it yourself.",
    LIKELY_FALSE: "The scanner found a protection on the path, so this is probably safe.",
}


def plural(count: int, word: str) -> str:
    return f"{count} {word}" + ("" if count == 1 else "s")


class FindingDelegate(QStyledItemDelegate):
    """Draws one entry of the list: a severity bar, the title, the place and the evidence."""

    def sizeHint(self, option, index):
        height = QFontMetrics(theme.sized_font(1.0, True)).height() + QFontMetrics(theme.sized_font(0.92)).height()
        return QSize(200, height + 24)

    def paint(self, painter: QPainter, option, index):
        finding, is_new = index.data(ROLE), index.data(ROLE + 1)
        painter.save()
        area = option.rect
        chosen = bool(option.state & QStyle.StateFlag.State_Selected)
        hover = bool(option.state & QStyle.StateFlag.State_MouseOver)
        painter.fillRect(area, theme.color("main_soft" if chosen else "raised" if hover else "panel"))
        painter.fillRect(QRect(area.left(), area.top(), 4, area.height() - 1), theme.color(finding.severity))
        painter.setPen(theme.color("line"))
        painter.drawLine(area.left() + 4, area.bottom(), area.right(), area.bottom())
        if chosen and option.state & QStyle.StateFlag.State_HasFocus:
            painter.setPen(theme.color("main"))
            painter.drawRect(area.adjusted(4, 0, -1, -2))

        inner = area.adjusted(16, 10, -12, -12)
        small = theme.sized_font(0.92)
        right = "Probably safe" if finding.evidence == LIKELY_FALSE else finding.evidence
        if finding.status != UNREVIEWED:
            right = finding.status
        width = QFontMetrics(small).horizontalAdvance(right)
        painter.setFont(small)
        painter.setPen(theme.color("ink" if right in ("Likely", VERIFIED) else "soft"))
        painter.drawText(inner, Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignTop, right)

        bold = theme.sized_font(1.0, True)
        painter.setFont(bold)
        painter.setPen(theme.color("soft" if finding.status == DISMISSED else "ink"))
        title = QFontMetrics(bold).elidedText(CATALOG[finding.vuln_id].title, Qt.TextElideMode.ElideRight,
                                              inner.width() - width - 12)
        painter.drawText(inner, Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignTop, title)

        painter.setFont(small)
        room = inner.width()
        if is_new:
            text = "New"
            painter.setPen(theme.color("main"))
            painter.drawText(inner, Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignBottom, text)
            room -= QFontMetrics(small).horizontalAdvance(text) + 12
        painter.setPen(theme.color("soft"))
        place = QFontMetrics(small).elidedText(f"{finding.file}, line {finding.line}",
                                               Qt.TextElideMode.ElideMiddle, room)
        painter.drawText(inner, Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignBottom, place)
        painter.restore()


class ResultsPage(QWidget):
    scan_again = Signal()
    go_to_scan = Signal()
    go_to_settings = Signal()
    explain = Signal(object, bool)              # list of findings, ask again?
    stop_ai = Signal()
    reviewed = Signal(object)                   # Finding

    def __init__(self, settings):
        super().__init__()
        self.settings = settings
        self.setObjectName("page")
        self.result: ScanResult | None = None
        self.new_ones: set[str] = set()
        self.waiting: set[str] = set()          # fingerprints that the AI is working on
        self.problems: dict[str, str] = {}      # fingerprint -> why the AI could not answer
        self.current: Finding | None = None

        self.pages = QStackedWidget()
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.addWidget(self.pages)
        self.pages.addWidget(self._empty_page())
        self.pages.addWidget(self._full_page())

    # --- layout -------------------------------------------------------------------------------
    def _empty_page(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(40, 34, 40, 30)
        layout.setSpacing(12)
        layout.addWidget(label("No results yet", font=theme.sized_font(1.8, True)))
        layout.addWidget(label("Scan a project first. Its findings are shown here.", "soft"))
        start = button("Choose a project", "main")
        start.clicked.connect(self.go_to_scan)
        layout.addLayout(row(start, stretch_last=True))
        layout.addStretch(1)
        return page

    def _full_page(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)
        head = QVBoxLayout()
        head.setContentsMargins(24, 20, 24, 14)
        head.setSpacing(6)
        self.title = label("", font=theme.sized_font(1.5, True), wrap=False)
        self.title.setMinimumWidth(80)
        again = button("Scan again")
        again.clicked.connect(self.scan_again)
        self.explain_all = button("Explain all with AI")
        self.explain_all.clicked.connect(self._explain_all)
        save = button("Save report  \u25be", "main")
        menu = QMenu(save)
        for name in FORMATS:
            menu.addAction(name.split(" (*")[0], lambda n=name: self.save_report(n))
        menu.addSeparator()
        menu.addAction("Copy all as a request for your AI editor", self.copy_all)
        save.setMenu(menu)
        head.addLayout(row(self.title, None, again, self.explain_all, save))
        self.summary = label("", "soft")
        head.addWidget(self.summary)
        self.notes = QVBoxLayout()
        self.notes.setSpacing(6)
        head.addLayout(self.notes)

        self.chips = {}
        for severity in ("High", "Medium", "Low"):
            chip = button(severity, "chip", f"Show or hide {severity.lower()} severity")
            chip.setCheckable(True)
            chip.setChecked(True)
            chip.toggled.connect(self.refresh_list)
            self.chips[severity] = chip
        self.view = QComboBox()
        self.view.addItems(VIEWS)
        self.view.setAccessibleName("Which findings to show")
        self.view.currentIndexChanged.connect(self.refresh_list)
        self.kind = QComboBox()
        self.kind.addItems(KINDS)
        self.kind.setAccessibleName("Which kind of problem to show")
        self.kind.currentIndexChanged.connect(self.refresh_list)
        self.search = QLineEdit()
        self.search.setPlaceholderText("Search by problem or file")
        self.search.setClearButtonEnabled(True)
        self.search.setFixedWidth(210)
        self.search.textChanged.connect(self.refresh_list)
        head.addSpacing(4)
        head.addLayout(row(self.view, self.kind, *self.chips.values(), None, self.search))
        layout.addLayout(head)

        self.list = QListWidget()
        self.list.setObjectName("findings")
        self.list.setItemDelegate(FindingDelegate(self.list))
        self.list.setMouseTracking(True)
        self.list.setVerticalScrollMode(QListWidget.ScrollMode.ScrollPerPixel)
        self.list.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.list.setMinimumWidth(270)
        self.list.setAccessibleName("Findings")
        self.list.currentItemChanged.connect(self._select)
        self.scroll = QScrollArea()
        self.scroll.setObjectName("detail")
        self.scroll.setWidgetResizable(True)
        self.scroll.setMinimumWidth(380)
        splitter = QSplitter()
        splitter.setHandleWidth(1)
        splitter.setChildrenCollapsible(False)
        splitter.addWidget(self.list)
        splitter.addWidget(self.scroll)
        splitter.setStretchFactor(0, 0)
        splitter.setStretchFactor(1, 1)
        splitter.setSizes([360, 760])
        layout.addWidget(splitter, 1)
        return page

    # --- showing a scan -------------------------------------------------------------------------
    def show_result(self, result: ScanResult | None, previous: ScanResult | None = None) -> None:
        self.stop_ai.emit()
        self.result, self.current = result, None
        self.waiting.clear()
        self.problems.clear()
        if result is None:
            self.pages.setCurrentIndex(0)
            return
        self.pages.setCurrentIndex(1)
        self.title.setText(result.name)
        files = ", ".join(plural(n, f"{language} file") for language, n in result.files_scanned.items()) or "settings files"
        parts = [f"Read {files} in {max(0.1, result.seconds):.1f} seconds."]
        self.new_ones = set()
        if previous is not None:
            self.new_ones, gone = compare(previous, result)
            parts.append(f"Since the last scan: {len(self.new_ones)} new, {len(gone)} no longer found.")
        safe = sum(f.evidence == LIKELY_FALSE for f in result.findings)
        if safe:
            parts.append(f"{safe} more look risky but are probably safe.")
        if result.ignored:
            parts.append(f"{result.ignored} ignored by a comment in the code.")
        self.summary.setText(" ".join(parts))
        clear_layout(self.notes)
        for note in result.notes:
            self.notes.addWidget(box("notice", label(note), margins=(12, 7, 12, 7)))
        for chip in self.chips.values():
            chip.blockSignals(True)
            chip.setChecked(True)
            chip.blockSignals(False)
        for choice in (self.view, self.kind):
            choice.blockSignals(True)
            choice.setCurrentIndex(0)
            choice.blockSignals(False)
        self.search.clear()
        self.refresh_list()

    def visible(self) -> list[Finding]:
        if self.result is None:
            return []
        fits, fits_kind = VIEWS[self.view.currentText()], KINDS[self.kind.currentText()]
        words = self.search.text().lower().split()
        return [f for f in self.result.findings if fits(f) and fits_kind(f.vuln_id)
                and all(w in f"{CATALOG[f.vuln_id].title} {CATALOG[f.vuln_id].cwe} {f.file} {f.id}".lower()
                        for w in words)]

    def refresh_list(self) -> None:
        keep = self.current.fingerprint if self.current else None
        findings = self.visible()
        for severity, chip in self.chips.items():
            chip.setText(f"{severity} {sum(f.severity == severity for f in findings)}")
        findings = [f for f in findings if self.chips[f.severity].isChecked()]
        self.list.blockSignals(True)
        self.list.clear()
        chosen = 0
        for index, finding in enumerate(findings):
            item = QListWidgetItem()
            item.setData(ROLE, finding)
            item.setData(ROLE + 1, finding.fingerprint in self.new_ones)
            item.setData(Qt.ItemDataRole.AccessibleTextRole,
                         f"{CATALOG[finding.vuln_id].title}, {finding.severity}, {finding.evidence}, "
                         f"{finding.file} line {finding.line}")
            self.list.addItem(item)
            if finding.fingerprint == keep:
                chosen = index
        self.list.blockSignals(False)
        self._update_ai_button()
        if findings:
            self.list.setCurrentRow(chosen)
            self._select(self.list.currentItem())
        else:
            self.current = None
            self._show_nothing()

    def _show_nothing(self) -> None:
        holder = QWidget()
        layout = QVBoxLayout(holder)
        layout.setContentsMargins(28, 26, 28, 26)
        layout.setSpacing(8)
        if self.result and not any(VIEWS["To look at"](f) for f in self.result.findings) \
                and self.view.currentIndex() == 0 and self.kind.currentIndex() == 0 and not self.search.text():
            layout.addWidget(label("No problems found", font=theme.sized_font(1.4, True)))
            layout.addWidget(label("This does not prove that the code is safe. A scanner cannot see every kind of "
                                   "mistake, such as wrong permissions or errors in the logic."))
        else:
            layout.addWidget(label("Nothing matches these filters", font=theme.sized_font(1.4, True)))
            layout.addWidget(label("Choose another view, switch on more severities, or clear the search."))
        layout.addStretch(1)
        holder.setObjectName("detail")
        self.scroll.setWidget(holder)

    # --- one finding --------------------------------------------------------------------------------
    def _select(self, item, _previous=None) -> None:
        if item is not None:
            self.current = item.data(ROLE)
            self.show_detail()

    def show_detail(self, keep_position: bool = False) -> None:
        f, position = self.current, self.scroll.verticalScrollBar().value()
        if f is None:
            return
        kind = CATALOG[f.vuln_id]
        holder = QWidget()
        holder.setObjectName("detail")
        side = QHBoxLayout(holder)
        side.setContentsMargins(28, 22, 28, 30)
        inside = QWidget()
        inside.setMaximumWidth(860)
        page = QVBoxLayout(inside)
        page.setContentsMargins(0, 0, 0, 0)
        page.setSpacing(8)
        side.addWidget(inside, 10)
        side.addStretch(1)

        page.addWidget(label(kind.title, font=theme.sized_font(1.5, True), select=True))
        severity = label(f"{f.severity} severity", f.severity, wrap=False)
        evidence = label("Probably safe" if f.evidence == LIKELY_FALSE else f"Evidence: {f.evidence}", wrap=False)
        evidence.setToolTip(EVIDENCE_HELP[f.evidence])
        page.addLayout(row(severity, evidence, label(kind.cwe, "soft", wrap=False),
                           label("Found by " + " and ".join(f.engines), "soft", wrap=False),
                           spacing=16, stretch_last=True))
        page.addWidget(marked_label(f.message))
        if f.protections:
            reasons = "\n".join("\u2022 " + p for p in f.protections)
            title = "Protection on the way" if f.evidence == LIKELY_FALSE else "Checks on the way that may not be enough"
            page.addWidget(box("notice", label(title, "section"), marked_label(reasons)))
        elif f.evidence == "Potential":
            page.addWidget(label(EVIDENCE_HELP["Potential"], "soft"))

        if len(f.steps) > 1:
            page.addSpacing(8)
            page.addWidget(label("Path of the untrusted data" if f.vuln_id != "random" else "Path of the value",
                                 "section"))
            if f.path_reconstructed:
                page.addWidget(label("Rebuilt from variable names, because the free Semgrep does not give the path.",
                                     "soft"))
            page.addWidget(Trace(f.steps))

        page.addSpacing(8)
        copy = button("Copy place", "link", "Copy the file name and line")
        copy.clicked.connect(lambda: QGuiApplication.clipboard().setText(f"{f.file}:{f.line}"))
        tools = [label("Code", "section", wrap=False), label(f"{f.file}, line {f.line}", "soft", wrap=False, select=True), None]
        if self._file_on_disk(f):
            editor = button("Open in VS Code", "link")
            editor.clicked.connect(lambda: self._open_editor(f))
            tools.append(editor)
        page.addLayout(row(*tools, copy))
        page.addWidget(CodeView(f.context, f.language, f.line))

        page.addSpacing(8)
        page.addWidget(label("Why it matters", "section"))
        page.addWidget(label(kind.why, select=True))
        page.addSpacing(4)
        page.addWidget(label("How to fix it", "section"))
        fix, example = advice(f)
        page.addWidget(label(fix, select=True))
        if example:
            page.addWidget(CodeView([(0, line) for line in example.split("\n")], f.language))
        ask_editor = button("Copy fix request")
        ask_editor.setSizePolicy(QSizePolicy.Policy.Fixed, QSizePolicy.Policy.Fixed)
        ask_editor.setToolTip("Copies the problem, the path of the data and the way to fix it as one request")
        said = label("Paste it into Cursor, Copilot, Claude or another AI tool, and it can fix this for you.", "soft")
        ask_editor.clicked.connect(lambda: self._copy_request(f, said))
        page.addSpacing(2)
        page.addLayout(row(ask_editor, said, spacing=12))

        page.addSpacing(10)
        page.addWidget(self._ai_box(f))
        page.addSpacing(6)
        page.addWidget(self._review_box(f))
        page.addStretch(1)
        self.scroll.setWidget(holder)
        if keep_position:
            holder.adjustSize()
            self.scroll.verticalScrollBar().setValue(position)

    def _copy_request(self, f: Finding, said) -> None:
        QGuiApplication.clipboard().setText(fix_prompt(f))
        said.setText("Copied. Paste it into your AI tool.")

    def copy_all(self) -> None:
        todo = [self.list.item(i).data(ROLE) for i in range(self.list.count())]
        QGuiApplication.clipboard().setText(all_prompt(self.result.name, todo))
        self.say(f"Copied {plural(len(todo), 'problem')} as one request. Paste it into your AI tool.")

    def _file_on_disk(self, f: Finding) -> bool:
        root = Path(self.result.project) if self.result else Path()
        return root.is_dir() and (root / f.file).is_file()

    def _open_editor(self, f: Finding) -> None:
        # A vscode:// address only opens the editor. Opening the file itself could run it on Windows.
        path = (Path(self.result.project) / f.file).as_posix()
        url = QUrl()
        url.setScheme("vscode")
        url.setHost("file")
        url.setPath(("" if path.startswith("/") else "/") + f"{path}:{f.line}")
        if not QDesktopServices.openUrl(url):
            QGuiApplication.clipboard().setText(f"{path}:{f.line}")

    # --- AI --------------------------------------------------------------------------------------------
    def _ai_box(self, f: Finding) -> QWidget:
        title = label("AI explanation", "section", wrap=False)
        if f.fingerprint in self.waiting:
            stop = button("Stop")
            stop.clicked.connect(self.stop_ai)
            frame = box("box", title, label("The AI is reading this code. On a laptop this can take a minute or more.",
                                            "soft"))
            frame.layout().addLayout(row(stop, stretch_last=True))
            return frame
        if f.ai:
            return self._answer_box(f, title)
        frame = box("box", title)
        layout = frame.layout()
        if f.fingerprint in self.problems:
            layout.addWidget(box("warning", label(self.problems[f.fingerprint], select=True), margins=(10, 7, 10, 7)))
        if self.settings.ai_provider == "off":
            layout.addWidget(label("AI is switched off. It can explain this code in simple words and suggest a fix. "
                                   "Ollama is free and keeps your code on this computer.", "soft"))
            setup = button("Set up AI")
            setup.clicked.connect(self.go_to_settings)
            layout.addLayout(row(setup, stretch_last=True))
        else:
            ask = button("Explain with AI")
            ask.clicked.connect(lambda: self.explain.emit([f], False))
            name = PROVIDERS[self.settings.ai_provider].title.split(" (")[0]
            layout.addLayout(row(ask, label(f"Uses {name}", "soft", wrap=False), stretch_last=True))
        return frame

    def _answer_box(self, f: Finding, title) -> QWidget:
        answer = f.ai
        frame = box("box", title, spacing=7)
        layout = frame.layout()
        if answer.get("suspicious_text"):
            layout.addWidget(box("warning", label(
                "This code contains text that seems to be written for an AI or claims to be safe. "
                "Do not rely on the AI's opinion here; look at the code yourself."), margins=(10, 7, 10, 7)))
        layout.addWidget(label(answer["explanation"], select=True))
        if answer.get("attack"):
            layout.addWidget(label("Example of misuse", "section"))
            layout.addWidget(CodeView([(0, line) for line in answer["attack"].split("\n")], ""))
        if answer.get("fix") or answer.get("fixed_code"):
            layout.addWidget(label("Suggested fix", "section"))
        if answer.get("fix"):
            layout.addWidget(label(answer["fix"], select=True))
        if answer.get("fixed_code"):
            layout.addWidget(CodeView([(0, line) for line in answer["fixed_code"].split("\n")], f.language))
        layout.addWidget(label("Opinion", "section"))
        layout.addWidget(label(f"{OPINION[answer['opinion']]} {answer.get('reason', '')}".strip(), select=True))
        layout.addWidget(label(f"Written by {answer.get('model', 'the AI')}. It can be wrong, so test a fix before you "
                               "use it. The opinion does not change the evidence above.", "soft"))
        again = button("Ask again", "link")
        again.clicked.connect(lambda: self.explain.emit([f], True))
        layout.addLayout(row(again, stretch_last=True))
        return frame

    def _explain_all(self) -> None:
        if self.waiting:
            self.stop_ai.emit()
            return
        todo = [self.list.item(i).data(ROLE) for i in range(self.list.count())]
        self.explain.emit([f for f in todo if not f.ai], False)

    def _update_ai_button(self) -> None:
        todo = sum(not self.list.item(i).data(ROLE).ai for i in range(self.list.count()))
        self.explain_all.setVisible(self.settings.ai_provider != "off")
        self.explain_all.setText(f"Stop AI ({len(self.waiting)} left)" if self.waiting else "Explain all with AI")
        self.explain_all.setEnabled(bool(self.waiting) or todo > 0)

    def ai_started(self, findings: list[Finding]) -> None:
        self.waiting = {f.fingerprint for f in findings}
        for f in findings:
            self.problems.pop(f.fingerprint, None)
        self._after_ai({self.current.fingerprint} if self.current else set())

    def ai_answered(self, fingerprint: str, answer: dict) -> None:
        self.waiting.discard(fingerprint)
        for finding in self.result.findings if self.result else []:
            if finding.fingerprint == fingerprint:
                finding.ai = answer
        self._after_ai({fingerprint})

    def ai_failed(self, fingerprint: str, reason: str) -> None:
        self.waiting.discard(fingerprint)
        self.problems[fingerprint] = reason
        self._after_ai({fingerprint})

    def ai_ended(self) -> None:
        changed, self.waiting = self.waiting, set()
        self._after_ai(changed)

    def _after_ai(self, changed: set[str]) -> None:
        self._update_ai_button()
        if self.current and self.current.fingerprint in changed:
            self.show_detail(keep_position=True)

    # --- the person's own decision ------------------------------------------------------------------------
    def _review_box(self, f: Finding) -> QWidget:
        real = button("It is a real problem", "chip")
        dismiss = button("It is not a problem", "chip")
        for item, status in ((real, VERIFIED), (dismiss, DISMISSED)):
            item.setCheckable(True)
            item.setChecked(f.status == status)
            item.clicked.connect(lambda _=False, s=status: self._review(f, UNREVIEWED if f.status == s else s))
        frame = box("box", label("Your decision", "section"),
                    label("Your decision is remembered in the next scans of this project.", "soft"))
        frame.layout().addLayout(row(real, dismiss, stretch_last=True))
        return frame

    def _review(self, f: Finding, status: str) -> None:
        f.status = status
        self.reviewed.emit(f)
        index = self.list.currentRow()
        still_there = VIEWS[self.view.currentText()](f)
        if not still_there:                      # move on to the next one instead of jumping to the top
            following = self.list.item(index + 1) or self.list.item(index - 1)
            self.current = following.data(ROLE) if following and following is not self.list.item(index) else None
        self.refresh_list()

    # --- reports ------------------------------------------------------------------------------------------
    def save_report(self, kind: str) -> None:
        suffix = FORMATS[kind][0]
        safe_name = "".join(c if c.isalnum() or c in "-_ " else "_" for c in self.result.name)
        start = str(Path(self.settings.last_folder or Path.home()) / f"{safe_name}-security-report{suffix}")
        chosen, _ = QFileDialog.getSaveFileName(self, "Save report", start, kind)
        if not chosen:
            return
        path = Path(chosen)
        if path.suffix.lower() != suffix:
            path = path.with_name(path.name + suffix)
        try:
            save_report(self.result, path)
        except OSError as error:
            self.say(f"The report could not be saved: {error.strerror or error}")
            return
        self.say(f"Report saved as {path}")

    def say(self, text: str) -> None:
        self.summary.setText(text)
        restyle(self.summary)
