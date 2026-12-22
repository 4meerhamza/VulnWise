# Build the desktop app:  pyinstaller packaging/vulnwise.spec
# PyInstaller builds only for the system it runs on. GitHub Actions builds for all three.
import sys
from pathlib import Path

root = Path(SPECPATH).parent
package = root / "vulnwise"
sys.path.insert(0, str(root))
from vulnwise import __version__

icon = root / "packaging" / {"win32": "icon.ico", "darwin": "icon.icns"}.get(sys.platform, "icon.png")

a = Analysis(
    [str(root / "packaging" / "start.py")],
    pathex=[str(root)],
    datas=[
        (str(package / "rules"), "vulnwise/rules"),
        (str(package / "data"), "vulnwise/data"),
        (str(package / "gui" / "icon.png"), "vulnwise/gui"),
        *((str(file), "vulnwise/gui") for file in (package / "gui").glob("*.svg")),
    ],
    hiddenimports=["vulnwise.cli", "vulnwise.mcp_server", "keyring.backends.Windows", "keyring.backends.macOS", "keyring.backends.SecretService"],
    excludes=["tkinter", "PySide6.QtQml", "PySide6.QtQuick", "PySide6.QtNetwork", "semgrep"],
)
pyz = PYZ(a.pure)
exe = EXE(pyz, a.scripts, exclude_binaries=True, name="VulnWise", console=False, icon=str(icon))
command = EXE(pyz, a.scripts, exclude_binaries=True, name="vulnwise-cli", console=True, icon=str(icon))
bundle = COLLECT(exe, command, a.binaries, a.datas, name="VulnWise")
if sys.platform == "darwin":
    app = BUNDLE(bundle, name="VulnWise.app", icon=str(icon), bundle_identifier="org.vulnwise.app",
                 version=__version__)
