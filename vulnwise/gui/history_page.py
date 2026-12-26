from __future__ import annotations

from datetime import datetime
from html import escape

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (QAbstractItemView, QHeaderView, QMessageBox, QTableWidget, QTableWidgetItem, QVBoxLayout,
                               QWidget)

from ..core.storage import Storage
from . import theme
from .widgets import button, label, row

COLUMNS = ["Project", "Scanned", "Files", "High", "Medium", "Low"]


class HistoryPage(QWidget):
    open_scan = Signal(int)

    def __init__(self, storage: Storage):
        super().__init__()
        self.storage = storage
        self.setObjectName("page")
        page = QVBoxLayout(self)
        page.setContentsMargins(40, 34, 40, 30)
        page.setSpacing(12)
        page.addWidget(label("History", font=theme.sized_font(1.8, True)))
        self.info = label("", "soft")
        page.addWidget(self.info)
        self.table = QTableWidget(0, len(COLUMNS))
        self.table.setHorizontalHeaderLabels(COLUMNS)
        self.table.horizontalHeaderItem(0).setTextAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        for column in range(2, len(COLUMNS)):
            self.table.horizontalHeaderItem(column).setTextAlignment(
                Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
        self.table.verticalHeader().hide()
        self.table.setShowGrid(False)
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        for column in range(1, len(COLUMNS)):
            self.table.horizontalHeader().setSectionResizeMode(column, QHeaderView.ResizeMode.ResizeToContents)
        self.table.horizontalHeader().setHighlightSections(False)
        self.table.doubleClicked.connect(self._open)
        self.table.itemSelectionChanged.connect(self._update_buttons)
        self.table.setAccessibleName("Earlier scans")
        page.addWidget(self.table, 1)
        self.open_button = button("Open results", "main")
        self.open_button.clicked.connect(self._open)
        self.delete_button = button("Delete")
        self.delete_button.clicked.connect(self._delete)
        page.addLayout(row(self.open_button, self.delete_button, stretch_last=True))
        self.refresh()

    def refresh(self) -> None:
        scans = self.storage.list_scans()
        self.table.setRowCount(len(scans))
        for line, scan in enumerate(scans):
            when = datetime.fromisoformat(scan["started"]).strftime("%d %b %Y, %H:%M")
            values = [scan["name"], when, scan["files"], scan["high"], scan["medium"], scan["low"]]
            for column, value in enumerate(values):
                item = QTableWidgetItem(str(value))
                item.setData(Qt.ItemDataRole.UserRole, scan["id"])
                if column == 0:
                    item.setToolTip(escape(scan["project"]))          # a tooltip could turn a folder name into HTML
                if column >= 2:
                    item.setTextAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
                if column >= 3 and value:
                    item.setForeground(theme.color(COLUMNS[column]))
                self.table.setItem(line, column, item)
        self.table.resizeRowsToContents()
        self.table.setVisible(bool(scans))
        self.open_button.setVisible(bool(scans))
        self.delete_button.setVisible(bool(scans))
        self.info.setText("Double-click a scan to open its results. History is stored only on this computer."
                          if scans else "No scans yet. Every scan you run is listed here.")
        if scans:
            self.table.selectRow(0)
        self._update_buttons()

    def _chosen(self) -> int | None:
        items = self.table.selectedItems()
        return items[0].data(Qt.ItemDataRole.UserRole) if items else None

    def _update_buttons(self) -> None:
        self.open_button.setEnabled(self._chosen() is not None)
        self.delete_button.setEnabled(self._chosen() is not None)

    def _open(self) -> None:
        if self._chosen() is not None:
            self.open_scan.emit(self._chosen())

    def _delete(self) -> None:
        chosen = self._chosen()
        if chosen is None:
            return
        name = self.table.selectedItems()[0].text()
        question = QMessageBox(QMessageBox.Icon.Question, "Delete scan", "", QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.Cancel, self)
        question.setTextFormat(Qt.TextFormat.PlainText)
        question.setText(f"Delete this scan of {name} from the history?")
        if question.exec() == QMessageBox.StandardButton.Yes:
            self.storage.delete_scan(chosen)
            self.refresh()
