#!/bin/sh
# Linux and macOS: sh run.sh   The first start installs everything, later starts are fast.
set -e
cd "$(dirname "$0")"
if [ ! -f .venv/installed.txt ]; then
    if ! command -v python3 >/dev/null; then
        echo "Python 3.10 or newer is needed. Install it first."
        exit 1
    fi
    echo "Preparing VulnWise. This happens only once and takes a few minutes."
    python3 -m venv .venv || { echo "On Debian, Ubuntu and Kali run: sudo apt install python3-venv"; exit 1; }
    .venv/bin/python -m pip install --upgrade pip --quiet
    .venv/bin/python -m pip install -e ".[app]"
    echo ok > .venv/installed.txt
fi
exec .venv/bin/python -m vulnwise gui
