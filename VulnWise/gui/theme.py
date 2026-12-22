"""Colours, fonts and the style sheet.

One idea holds the design together: people who look for leaks in pipes add a bright dye to the
water and follow it. VulnWise does the same with untrusted data, so magenta ("dye") is used only
for untrusted data and nothing else.
"""

from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtGui import QColor, QFont, QFontDatabase, QGuiApplication, QPalette
from PySide6.QtWidgets import QApplication

from ..core.paths import resource_dir

LIGHT = {
    "page": "#e9eff0", "panel": "#ffffff", "raised": "#f4f8f8", "ink": "#16282e", "soft": "#53676e",
    "line": "#cdd8db", "main": "#0f5c66", "on_main": "#ffffff", "main_hover": "#0b4851", "main_soft": "#d9e9eb",
    "dye": "#b01670", "dye_soft": "#f8e1ed", "High": "#b3261e", "Medium": "#8a5a00", "Low": "#3f6212",
}
DARK = {
    "page": "#0f181b", "panel": "#172327", "raised": "#1c2b30", "ink": "#e3ecee", "soft": "#9fb2b8",
    "line": "#30434a", "main": "#6fc3cc", "on_main": "#08262b", "main_hover": "#8fd3da", "main_soft": "#1f3c43",
    "dye": "#ff7cc0", "dye_soft": "#43203a", "High": "#ff8a80", "Medium": "#f0b849", "Low": "#a5cf6b",
}

CHEVRON, CHECK, CHECK_DARK = ((resource_dir() / "gui" / name).as_posix() for name in ("chevron.svg", "check.svg", "check-dark.svg"))

_current = dict(LIGHT)


def color(name: str) -> QColor:
    return QColor(_current[name])


def hex_color(name: str) -> str:
    return _current[name]


def code_font(scale: float = 0.95) -> QFont:
    font = QFontDatabase.systemFont(QFontDatabase.SystemFont.FixedFont)
    size = QApplication.font().pointSizeF()
    font.setPointSizeF(max(8.0, size * scale))
    return font


def sized_font(scale: float, bold: bool = False) -> QFont:
    font = QFont(QApplication.font())
    font.setPointSizeF(font.pointSizeF() * scale)
    font.setWeight(QFont.Weight.DemiBold if bold else QFont.Weight.Normal)
    return font


def apply_theme(app: QApplication, choice: str) -> None:
    dark = choice == "dark" or (choice == "system" and
                                QGuiApplication.styleHints().colorScheme() == Qt.ColorScheme.Dark)
    _current.clear()
    _current.update(DARK if dark else LIGHT)
    c = _current
    palette = QPalette()
    for role, name in {
        QPalette.ColorRole.Window: "page", QPalette.ColorRole.WindowText: "ink", QPalette.ColorRole.Base: "panel",
        QPalette.ColorRole.AlternateBase: "raised", QPalette.ColorRole.Text: "ink", QPalette.ColorRole.Button: "panel",
        QPalette.ColorRole.ButtonText: "ink", QPalette.ColorRole.Highlight: "main",
        QPalette.ColorRole.HighlightedText: "on_main", QPalette.ColorRole.Link: "main",
        QPalette.ColorRole.ToolTipBase: "panel", QPalette.ColorRole.ToolTipText: "ink",
        QPalette.ColorRole.PlaceholderText: "soft",
    }.items():
        palette.setColor(role, QColor(c[name]))
    for role in (QPalette.ColorRole.Text, QPalette.ColorRole.ButtonText, QPalette.ColorRole.WindowText):
        palette.setColor(QPalette.ColorGroup.Disabled, role, QColor(c["soft"]))
    app.setPalette(palette)
    app.setStyleSheet(_style(c))


def _style(c: dict) -> str:
    return f"""
    QWidget {{ color: {c['ink']}; }}
    QMainWindow, #page {{ background: {c['page']}; }}
    QToolTip {{ background: {c['panel']}; color: {c['ink']}; border: 1px solid {c['line']}; padding: 4px; }}

    #rail {{ background: {c['panel']}; border-right: 1px solid {c['line']}; }}
    #rail QPushButton {{ background: transparent; border: none; border-left: 3px solid transparent; border-radius: 0;
        text-align: left; padding: 11px 18px 11px 17px; }}
    #rail QPushButton:hover {{ background: {c['raised']}; }}
    #rail QPushButton:checked {{ background: {c['main_soft']}; border-left-color: {c['main']}; font-weight: 600; }}
    #rail QPushButton:focus {{ border-left-color: {c['ink']}; }}
    #rail QPushButton:checked:focus {{ border-left-color: {c['main']}; }}

    QPushButton {{ background: {c['panel']}; border: 1px solid {c['line']}; border-radius: 5px; padding: 7px 14px; }}
    QPushButton:hover {{ background: {c['raised']}; border-color: {c['soft']}; }}
    QPushButton:focus {{ border: 2px solid {c['main']}; padding: 6px 13px; }}
    QPushButton:disabled {{ color: {c['soft']}; background: {c['page']}; }}
    QPushButton[look="main"] {{ background: {c['main']}; color: {c['on_main']}; border-color: {c['main']}; font-weight: 600; }}
    QPushButton[look="main"]:hover {{ background: {c['main_hover']}; }}
    QPushButton[look="main"]:focus {{ border-color: {c['ink']}; }}
    QPushButton[look="main"]:disabled {{ background: {c['line']}; color: {c['soft']}; border-color: {c['line']}; }}
    QPushButton[look="link"] {{ background: transparent; border: none; color: {c['main']}; padding: 4px 2px;
        text-align: left; text-decoration: underline; }}
    QPushButton[look="link"]:focus {{ border: 1px solid {c['main']}; }}
    QPushButton[look="chip"] {{ padding: 5px 11px; color: {c['soft']}; }}
    QPushButton[look="chip"]:checked {{ background: {c['main_soft']}; border-color: {c['main']}; color: {c['ink']}; }}
    QPushButton::menu-indicator {{ width: 0; }}

    QLineEdit, QComboBox {{ background: {c['panel']}; border: 1px solid {c['line']}; border-radius: 5px;
        padding: 5px 9px; min-height: 21px; selection-background-color: {c['main']}; selection-color: {c['on_main']}; }}
    QLineEdit:focus, QComboBox:focus {{ border: 2px solid {c['main']}; padding: 4px 8px; }}
    QComboBox QLineEdit, QComboBox QLineEdit:focus {{ background: transparent; border: none; padding: 0; min-height: 0; }}
    QComboBox::drop-down {{ border: none; width: 26px; }}
    QComboBox::down-arrow {{ image: url("{CHEVRON}"); width: 12px; height: 12px; }}
    QComboBox QAbstractItemView {{ background: {c['panel']}; border: 1px solid {c['line']}; outline: 0;
        selection-background-color: {c['main_soft']}; selection-color: {c['ink']}; }}
    QCheckBox {{ spacing: 8px; padding: 3px 0; }}
    QCheckBox::indicator {{ width: 14px; height: 14px; border: 1px solid {c['soft']}; border-radius: 3px; background: {c['panel']}; }}
    QCheckBox::indicator:hover {{ border-color: {c['main']}; }}
    QCheckBox::indicator:checked {{ background: {c['main']}; border-color: {c['main']};
        image: url("{CHECK if c['on_main'] == '#ffffff' else CHECK_DARK}"); }}
    QCheckBox::indicator:disabled {{ border-color: {c['line']}; background: {c['line']}; }}
    QCheckBox:focus {{ color: {c['main']}; }}
    QMenu {{ background: {c['panel']}; border: 1px solid {c['line']}; padding: 4px; }}
    QMenu::item {{ padding: 7px 22px 7px 12px; border-radius: 4px; }}
    QMenu::item:selected {{ background: {c['main_soft']}; }}

    QScrollArea {{ background: transparent; border: none; }}
    QScrollBar:vertical {{ background: transparent; width: 11px; margin: 0; }}
    QScrollBar:horizontal {{ background: transparent; height: 11px; margin: 0; }}
    QScrollBar::handle {{ background: {c['line']}; border-radius: 4px; margin: 2px; min-height: 30px; min-width: 30px; }}
    QScrollBar::handle:hover {{ background: {c['soft']}; }}
    QScrollBar::add-line, QScrollBar::sub-line {{ width: 0; height: 0; }}
    QScrollBar::add-page, QScrollBar::sub-page {{ background: transparent; }}
    QSplitter::handle {{ background: {c['line']}; }}

    QProgressBar {{ background: {c['line']}; border: none; border-radius: 3px; min-height: 6px; max-height: 6px; }}
    QProgressBar::chunk {{ background: {c['main']}; border-radius: 3px; }}

    #findings, #detail {{ background: {c['panel']}; border: none; }}
    #findings {{ outline: 0; }}
    #drop {{ background: {c['panel']}; border: 2px dashed {c['line']}; border-radius: 8px; }}
    #drop[active="true"] {{ border-color: {c['main']}; background: {c['main_soft']}; }}
    #drop[filled="true"] {{ border-style: solid; }}
    #box {{ background: {c['raised']}; border: 1px solid {c['line']}; border-radius: 6px; }}
    #notice {{ background: {c['main_soft']}; border-radius: 5px; }}
    #warning {{ background: {c['dye_soft']}; border-radius: 5px; }}
    #code {{ background: {c['raised']}; border: 1px solid {c['line']}; border-radius: 5px;
        selection-background-color: {c['main']}; selection-color: {c['on_main']}; }}
    QLabel[look="soft"] {{ color: {c['soft']}; }}
    QLabel[look="section"] {{ color: {c['main']}; font-weight: 600; }}
    QLabel[look="High"] {{ color: {c['High']}; font-weight: 600; }}
    QLabel[look="Medium"] {{ color: {c['Medium']}; font-weight: 600; }}
    QLabel[look="Low"] {{ color: {c['Low']}; font-weight: 600; }}

    QTableWidget {{ background: {c['panel']}; border: 1px solid {c['line']}; border-radius: 6px; outline: 0;
        gridline-color: transparent; }}
    QTableWidget::item {{ padding: 8px; border-bottom: 1px solid {c['line']}; }}
    QTableWidget::item:selected {{ background: {c['main_soft']}; color: {c['ink']}; }}
    QHeaderView::section {{ background: {c['panel']}; color: {c['soft']}; border: none;
        border-bottom: 1px solid {c['line']}; padding: 8px; text-align: left; }}
    """
