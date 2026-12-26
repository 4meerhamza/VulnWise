"""Starts the desktop app."""

from __future__ import annotations

import logging
import os
import sys
from logging.handlers import RotatingFileHandler

from . import APP_NAME


def main() -> int:
    from PySide6.QtCore import Qt
    from PySide6.QtGui import QIcon
    from PySide6.QtWidgets import QApplication, QMessageBox

    from .core.paths import data_dir, resource_dir
    from .core.safe import private
    from .core.settings import Settings
    from .core.storage import Storage
    from .gui.main_window import MainWindow
    from .gui.theme import apply_theme

    if sys.platform == "win32":              # never start programs from the folder in which the app was opened
        os.environ["NoDefaultCurrentDirectoryInExePath"] = "1"
    log = logging.getLogger("vulnwise")
    log.addHandler(RotatingFileHandler(data_dir() / "vulnwise.log", maxBytes=500_000, backupCount=1, encoding="utf-8", errors="replace"))
    private(data_dir() / "vulnwise.log")
    log.setLevel(logging.INFO)

    if sys.platform == "win32":              # show our own icon in the taskbar
        import ctypes
        ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("VulnWise.App")
    app = QApplication(sys.argv)
    app.setApplicationName(APP_NAME)
    app.setStyle("Fusion")
    app.setWindowIcon(QIcon(str(resource_dir() / "gui" / "icon.png")))
    settings = Settings.load()
    apply_theme(app, settings.theme)

    def report(kind, error, trace):
        log.error("Unexpected error", exc_info=(kind, error, trace))
        box = QMessageBox(QMessageBox.Icon.Critical, APP_NAME, "")
        box.setTextFormat(Qt.TextFormat.PlainText)           # the text can hold a piece of the scanned code
        box.setText(f"An unexpected problem occurred ({kind.__name__}: {error}). "
                    "The details are in vulnwise.log in the data folder.")
        box.exec()
    sys.excepthook = report

    window = MainWindow(settings, Storage())
    window.show()
    return app.exec()


if __name__ == "__main__":
    sys.exit(main())
