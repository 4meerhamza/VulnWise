"""Small building blocks of the window.

Text from scanned projects is untrusted. Qt labels can turn text into HTML by themselves, so every
label here is either set to plain text or gets text that was escaped first.
"""

from __future__ import annotations

import re
from html import escape
from pathlib import Path

from PySide6.QtCore import QPointF, QRectF, QSize, Qt, Signal
from PySide6.QtGui import QFontMetrics, QPainter, QPen, QSyntaxHighlighter, QTextCharFormat, QTextFormat
from PySide6.QtWidgets import (QFrame, QHBoxLayout, QLabel, QPlainTextEdit, QPushButton, QSizePolicy, QTextEdit,
                               QVBoxLayout, QWidget)

from ..core.collector import LANGUAGE_BY_SUFFIX
from ..core.models import Step
from . import theme


def label(text: str = "", look: str = "", font=None, wrap: bool = True, select: bool = False) -> QLabel:
    """A label that shows its text exactly as it is."""
    item = QLabel()
    item.setTextFormat(Qt.TextFormat.PlainText)
    item.setText(text)
    item.setWordWrap(wrap)
    if look:
        item.setProperty("look", look)
    if font is not None:
        item.setFont(font)
    if select:
        item.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
    return item


def marked_label(text: str, look: str = "", select: bool = True) -> QLabel:
    """Like label(), but `words between backticks` are shown in the code font."""
    item = label("", look, select=select)
    item.setTextFormat(Qt.TextFormat.RichText)
    html = re.sub(r"`([^`]+)`", r"<code>\1</code>", escape(text))
    item.setText(html.replace("\n", "<br>"))
    return item


def button(text: str, look: str = "", tip: str = "") -> QPushButton:
    item = QPushButton(text)
    item.setCursor(Qt.CursorShape.PointingHandCursor)
    if look:
        item.setProperty("look", look)
    if tip:
        item.setToolTip(tip)
    return item


def restyle(widget: QWidget) -> None:
    """Needed after a property that the style sheet uses has changed."""
    widget.style().unpolish(widget)
    widget.style().polish(widget)


def box(name: str, *widgets, margins=(14, 11, 14, 11), spacing: int = 6) -> QFrame:
    frame = QFrame()
    frame.setObjectName(name)
    layout = QVBoxLayout(frame)
    layout.setContentsMargins(*margins)
    layout.setSpacing(spacing)
    for widget in widgets:
        layout.addWidget(widget)
    return frame


def clear_layout(layout) -> None:
    while layout.count():
        item = layout.takeAt(0)
        if item.widget():
            item.widget().hide()
            item.widget().deleteLater()
        elif item.layout():
            clear_layout(item.layout())


class ElidedLabel(QLabel):
    """One line of code that ends with ... when there is not enough room."""

    def __init__(self, text: str, look: str = ""):
        super().__init__()
        self.setTextFormat(Qt.TextFormat.PlainText)
        self._full = text
        self.setFont(theme.code_font())
        self.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        if look:
            self.setProperty("look", look)
        self.setText(text)

    def resizeEvent(self, event):
        super().resizeEvent(event)
        short = QFontMetrics(self.font()).elidedText(self._full, Qt.TextElideMode.ElideRight, self.width())
        self.setText(short)
        self.setToolTip(escape(self._full) if short != self._full else "")

    def minimumSizeHint(self):
        return QSize(60, super().minimumSizeHint().height())


# === The path of untrusted data ==========================================================
class TraceStep(QWidget):
    """One stop on the path. The dye line on the left connects all stops."""

    GUTTER = 30

    def __init__(self, step: Step, first: bool, last: bool, show_file: bool):
        super().__init__()
        self.first, self.last = first, last
        layout = QVBoxLayout(self)
        layout.setContentsMargins(self.GUTTER, 7 if first else 9, 0, 9 if not last else 5)
        layout.setSpacing(2)
        self.title = marked_label(step.label, select=False)
        if first or last:
            font = self.title.font()
            font.setWeight(font.Weight.DemiBold)
            self.title.setFont(font)
        layout.addWidget(self.title)
        layout.addWidget(ElidedLabel(step.code))
        place = f"{step.file}, line {step.line}" if show_file else f"Line {step.line}"
        layout.addWidget(label(place, "soft"))

    def paintEvent(self, event):
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        dye = theme.color("dye")
        x = 9.0
        middle = self.title.y() + QFontMetrics(self.title.font()).height() / 2 + 1
        painter.setPen(QPen(dye, 3))
        painter.drawLine(QPointF(x, middle if self.first else 0), QPointF(x, middle if self.last else self.height()))
        painter.setPen(QPen(dye, 2.5))
        if self.last:                                   # the dangerous call: a filled dot
            painter.setBrush(dye)
            painter.drawEllipse(QPointF(x, middle), 6.5, 6.5)
        elif self.first:                                # where the data enters: an open ring
            painter.setBrush(theme.color("panel"))
            painter.drawEllipse(QPointF(x, middle), 6, 6)
        else:
            painter.setBrush(theme.color("panel"))
            painter.drawEllipse(QPointF(x, middle), 3.5, 3.5)


class Trace(QWidget):
    def __init__(self, steps: list[Step]):
        super().__init__()
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)
        many_files = len({s.file for s in steps}) > 1
        for index, step in enumerate(steps):
            layout.addWidget(TraceStep(step, index == 0, index == len(steps) - 1, many_files))
        self.setAccessibleName("Path of the data: " + "; ".join(
            f"line {s.line}, {s.label.replace('`', '')}" for s in steps))


# === Code with line numbers ================================================================
class _Colours(QSyntaxHighlighter):
    WORDS = {
        "Python": "and as assert async await break class continue def del elif else except finally for from global if "
                  "import in is lambda None not or pass raise return True False try while with yield match case",
        "JavaScript": "async await break case catch class const continue default else export extends false finally for "
                      "from function if import in let new null of return switch this throw true try typeof undefined var "
                      "while",
        "PHP": "array as break case catch class const continue default echo else elseif extends false finally for "
               "foreach function if include new null private protected public require return static switch throw true "
               "try use while",
    }

    def __init__(self, document, language: str):
        super().__init__(document)
        words = "|".join(self.WORDS.get(language, "").split())
        comment = r"#[^\n]*" if language in ("Python", "Settings") else r"//[^\n]*|/\*.*?\*/"
        self.pattern = re.compile(
            rf"(?P<string>\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*'|`(?:\\.|[^`\\])*`)|(?P<comment>{comment})"
            + (rf"|(?P<word>\b(?:{words})\b)" if words else ""))
        self.formats = {}
        for name, colour, bold in (("string", "main", False), ("comment", "soft", False), ("word", "ink", True)):
            self.formats[name] = QTextCharFormat()
            self.formats[name].setForeground(theme.color(colour))
            if bold:
                self.formats[name].setFontWeight(600)

    def highlightBlock(self, text):
        for match in self.pattern.finditer(text):
            self.setFormat(match.start(), match.end() - match.start(), self.formats[match.lastgroup])


class _LineNumbers(QWidget):
    def __init__(self, view: "CodeView"):
        super().__init__(view)
        self.view = view

    def paintEvent(self, event):
        view, painter = self.view, QPainter(self)
        painter.setFont(view.font())
        block = view.firstVisibleBlock()
        while block.isValid() and block.blockNumber() < len(view.numbers):
            area = view.blockBoundingGeometry(block).translated(view.contentOffset())
            number = view.numbers[block.blockNumber()]
            painter.setPen(theme.color("dye" if number == view.marked else "soft"))
            painter.drawText(QRectF(0, area.top(), self.width() - 8, area.height()),
                             Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter, str(number))
            block = block.next()


class CodeView(QPlainTextEdit):
    """Read-only code, tall enough to show all its lines. The reported line is marked."""

    def __init__(self, lines: list[tuple[int, str]], language: str, marked: int = 0):
        super().__init__()
        self.setObjectName("code")
        self.setReadOnly(True)
        self.setLineWrapMode(QPlainTextEdit.LineWrapMode.NoWrap)
        self.setFont(theme.code_font())
        self.setVerticalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.numbers = [n for n, _ in lines]
        self.marked = marked
        self.setPlainText("\n".join(text.expandtabs(4) for _, text in lines))
        self._colours = _Colours(self.document(), language)
        metrics = self.fontMetrics()
        self.gutter = metrics.horizontalAdvance(str(max(self.numbers, default=0))) + 22 if any(self.numbers) else 6
        self.setViewportMargins(self.gutter, 0, 0, 0)
        self.side = _LineNumbers(self) if any(self.numbers) else None
        line_height = max(metrics.lineSpacing(), int(self.blockBoundingRect(self.document().firstBlock()).height() + 0.99))
        height = line_height * max(len(lines), 1) + 2 * int(self.document().documentMargin()) + 4
        widest = max((metrics.horizontalAdvance(t.expandtabs(4)) for _, t in lines), default=0)
        self._height, self._widest = height, widest
        self.setFixedHeight(height)
        if marked and marked in self.numbers:
            place = QTextEdit.ExtraSelection()
            place.format.setBackground(theme.color("dye_soft"))
            place.format.setProperty(QTextFormat.Property.FullWidthSelection, True)
            place.cursor = self.textCursor()
            place.cursor.movePosition(place.cursor.MoveOperation.Start)
            place.cursor.movePosition(place.cursor.MoveOperation.Down, n=self.numbers.index(marked))
            self.setExtraSelections([place])
        self.setAccessibleName("Code" + (f", line {marked} is marked" if marked else ""))

    def resizeEvent(self, event):
        super().resizeEvent(event)
        if self.side:
            area = self.contentsRect()
            self.side.setGeometry(area.left(), area.top(), self.gutter, area.height())
        needs_bar = self._widest + 14 > self.viewport().width()
        extra = self.horizontalScrollBar().sizeHint().height() if needs_bar else 0
        if self.height() != self._height + extra:
            self.setFixedHeight(self._height + extra)

    def wheelEvent(self, event):
        if abs(event.angleDelta().x()) > abs(event.angleDelta().y()):
            super().wheelEvent(event)
        else:
            event.ignore()                  # let the page scroll


# === Dropping a project on the window ==========================================================
def usable_target(path: Path) -> bool:
    return path.is_dir() or path.suffix.lower() == ".zip" or path.suffix.lower() in LANGUAGE_BY_SUFFIX


class DropArea(QFrame):
    dropped = Signal(str)
    refused = Signal(str)

    def __init__(self):
        super().__init__()
        self.setObjectName("drop")
        self.setAcceptDrops(True)
        self.setMinimumHeight(190)
        self.content = QVBoxLayout(self)
        self.content.setContentsMargins(24, 22, 24, 22)
        self.content.setSpacing(8)

    def _set(self, name: str, value: bool):
        self.setProperty(name, "true" if value else "false")
        restyle(self)

    def set_filled(self, filled: bool):
        self._set("filled", filled)

    def dragEnterEvent(self, event):
        if event.mimeData().hasUrls():
            event.acceptProposedAction()
            self._set("active", True)

    def dragLeaveEvent(self, event):
        self._set("active", False)

    def dropEvent(self, event):
        self._set("active", False)
        paths = [Path(u.toLocalFile()) for u in event.mimeData().urls() if u.isLocalFile()]
        good = [p for p in paths if usable_target(p)]
        if good:
            self.dropped.emit(str(good[0]))
        else:
            self.refused.emit("Drop a project folder, a ZIP file, or a Python, JavaScript, TypeScript or PHP file.")


def row(*items, spacing: int = 8, stretch_last: bool = False) -> QHBoxLayout:
    layout = QHBoxLayout()
    layout.setSpacing(spacing)
    for item in items:
        if item is None:
            layout.addStretch(1)
        elif isinstance(item, QWidget):
            layout.addWidget(item)
        else:
            layout.addLayout(item)
    if stretch_last:
        layout.addStretch(1)
    return layout


__all__ = ["CodeView", "DropArea", "ElidedLabel", "Trace", "box", "button", "clear_layout", "label",
           "marked_label", "restyle", "row", "usable_target"]
