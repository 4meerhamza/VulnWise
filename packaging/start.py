"""Entry point of the packaged app. `VulnWise --self-test` checks that the package is complete."""

import os
import sys


def self_test() -> int:
    os.environ["QT_QPA_PLATFORM"] = "offscreen"
    import tempfile
    os.environ["VULNWISE_HOME"] = tempfile.mkdtemp(prefix="vulnwise-test-")
    from PySide6.QtWidgets import QApplication

    from pathlib import Path

    from vulnwise.core.paths import resource_dir
    from vulnwise.core.scanner import scan
    from vulnwise.core.settings import Settings
    from vulnwise.core.storage import Storage
    from vulnwise.gui.main_window import MainWindow
    from vulnwise.gui.theme import apply_theme

    project = Path(tempfile.mkdtemp(prefix="vulnwise-test-"))          # one known problem for every analyzer
    for name, text in {
        "a.py": "from flask import request\ndef f():\n    eval(request.args['x'])\n",
        "b.ts": "export async function GET(request: Request) {\n  eval(new URL(request.url).searchParams.get('x'));\n}\n",
        "c.php": "<?php\nsystem($_GET['x']);\n",
        "package.json": '{"dependencies": {"next": "14.2.5"}}',
    }.items():
        (project / name).write_text(text, encoding="utf-8")
    result = scan(project)
    app = QApplication([])
    apply_theme(app, "light")
    window = MainWindow(Settings(), Storage())
    window.show_result(result)
    app.processEvents()
    count = window.results_page.list.count()
    window.close()
    print(f"{count} findings, engines: {', '.join(result.engines)}, notes: {result.notes}")
    found = {f.file for f in result.findings}
    return 0 if count >= 4 and found >= {"a.py", "b.ts", "c.php", "package.json"} and (resource_dir() / "gui" / "icon.png").exists() else 1


if __name__ == "__main__":
    if "--self-test" in sys.argv:
        sys.exit(self_test())
    arguments = sys.argv[1:]
    if arguments[:2] == ["-m", "vulnwise"]:          # the check before `git push` calls it like this
        arguments = arguments[2:]
    if arguments:
        from vulnwise.cli import main as command
        sys.exit(command(arguments))
    from vulnwise.app import main
    sys.exit(main())
