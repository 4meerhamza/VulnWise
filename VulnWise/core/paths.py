"""Where VulnWise keeps its own files, on Windows, macOS and Linux."""

from __future__ import annotations

import os
import sys
from pathlib import Path


def resource_dir() -> Path:
    """The folder with the rules and the sample project (also inside a packaged app)."""
    packed = getattr(sys, "_MEIPASS", None)
    return Path(packed) / "vulnwise" if packed else Path(__file__).resolve().parent.parent


def data_dir() -> Path:
    """The folder for the scan history and settings of this user."""
    custom = os.environ.get("VULNWISE_HOME")
    if custom:
        folder = Path(custom)
    elif os.name == "nt":
        folder = Path(os.environ.get("APPDATA", Path.home() / "AppData" / "Roaming")) / "VulnWise"
    elif sys.platform == "darwin":
        folder = Path.home() / "Library" / "Application Support" / "VulnWise"
    else:
        folder = Path(os.environ.get("XDG_DATA_HOME", Path.home() / ".local" / "share")) / "vulnwise"
    folder.mkdir(parents=True, exist_ok=True)
    return folder
