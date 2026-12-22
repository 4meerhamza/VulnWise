"""Slow work runs in the background, so the window never freezes."""

from __future__ import annotations

import logging
from pathlib import Path

from PySide6.QtCore import QThread, Signal

from ..core.ai.explainer import explain
from ..core.ai.prompts import BadAnswer
from ..core.ai.providers import AIConfig, AIError, ask, list_ollama_models
from ..core.collector import UnsafeArchive
from ..core.engines.semgrep_engine import Cancelled, semgrep_version
from ..core.models import Finding
from ..core.scanner import ScanOptions, scan
from ..core.storage import Storage

log = logging.getLogger("vulnwise")


class ScanWorker(QThread):
    progress = Signal(int, str)
    succeeded = Signal(object)
    failed = Signal(str)
    cancelled = Signal()

    def __init__(self, target: Path, options: ScanOptions, storage: Storage):
        super().__init__()
        self.target, self.options, self.storage = target, options, storage
        self._stop = False

    def stop(self):
        self._stop = True

    def run(self):
        try:
            result = scan(self.target, self.options, self.progress.emit, lambda: self._stop)
            if result.files_scanned or result.findings:
                self.storage.save_scan(result)
                self.storage.apply_reviews(result)
            self.succeeded.emit(result)
        except Cancelled:
            self.cancelled.emit()
        except (UnsafeArchive, OSError) as error:
            self.failed.emit(str(error))
        except Exception as error:                 # a bug in VulnWise: say so, and keep the details
            log.exception("Scan failed")
            self.failed.emit(f"VulnWise ran into an unexpected problem ({type(error).__name__}: {error}). "
                             "The details are in vulnwise.log in the data folder.")


class AIWorker(QThread):
    """Explains one or more findings, one after the other."""

    answered = Signal(str, dict)                    # fingerprint, answer
    failed = Signal(str, str)                       # fingerprint, reason
    ended = Signal()

    def __init__(self, findings: list[Finding], config: AIConfig, storage: Storage, fresh: bool = False):
        super().__init__()
        self.findings, self.config, self.storage, self.fresh = findings, config, storage, fresh
        self._stop = False

    def stop(self):
        self._stop = True

    def run(self):
        for finding in self.findings:
            if self._stop:
                break
            try:
                self.answered.emit(finding.fingerprint, explain(finding, self.config, self.storage, self.fresh))
            except BadAnswer as error:
                self.failed.emit(finding.fingerprint, str(error))
            except AIError as error:
                self.failed.emit(finding.fingerprint, str(error))
                break                               # the next request would fail in the same way
            except Exception as error:
                log.exception("AI request failed")
                self.failed.emit(finding.fingerprint, f"Unexpected problem: {error}")
                break
        self.ended.emit()


class TaskWorker(QThread):
    """Runs one small function in the background and hands back its result or its error."""

    succeeded = Signal(object)
    failed = Signal(str)

    def __init__(self, function):
        super().__init__()
        self.function = function

    def run(self):
        try:
            self.succeeded.emit(self.function())
        except Exception as error:
            self.failed.emit(str(error))


def test_connection(config: AIConfig) -> str:
    ask(config, "This is a connection test. Fill every text field with the word ok and use the opinion unsure.",
        timeout=120)
    return f"It works. {config.model} answered."


__all__ = ["AIWorker", "ScanWorker", "TaskWorker", "list_ollama_models", "semgrep_version", "test_connection"]
