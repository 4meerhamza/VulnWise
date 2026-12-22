"""Measure VulnWise (and Bandit) on the OWASP Benchmark for Python.

    git clone https://github.com/OWASP-Benchmark/BenchmarkPython.git
    python scripts/owasp_benchmark.py path/to/BenchmarkPython [--half dev|test] [--bandit] [--show]

The 1,230 cases are split in two halves by number. Odd numbers ("dev") may be looked at while
improving the scanner. Even numbers ("test") are only for the final measurement.
"""

from __future__ import annotations

import argparse
import csv
import json
import subprocess
import sys
from collections import defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from vulnwise.core.models import LIKELY_FALSE      # noqa: E402
from vulnwise.core.scanner import ScanOptions, scan  # noqa: E402

CATEGORY = {
    "sqli": {"sqli"}, "cmdi": {"cmdi"}, "codeinj": {"codei"}, "pathtraver": {"path"}, "xss": {"xss", "ssti"},
    "redirect": {"redirect"}, "deserialization": {"deser"}, "hash": {"crypto"}, "weakrand": {"random"},
    "securecookie": {"cookie"}, "xxe": {"xxe"},
    "ldapi": {"ldapi"}, "xpathi": {"xpath"},
}
BANDIT = {
    "sqli": {"B608"}, "cmdi": {"B602", "B603", "B604", "B605", "B606", "B607", "B609"}, "codeinj": {"B102", "B307"},
    "pathtraver": set(), "xss": {"B701", "B702", "B703", "B704"}, "redirect": set(),
    "deserialization": {"B301", "B302", "B506"}, "hash": {"B303", "B324"}, "weakrand": {"B311"},
    "securecookie": set(), "ldapi": set(), "xpathi": set(), "xxe": {"B313", "B314", "B315", "B316", "B317", "B318", "B319", "B320", "B405", "B406", "B410"},
}


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("folder", type=Path)
    parser.add_argument("--half", choices=["dev", "test", "all"], default="dev")
    parser.add_argument("--bandit", action="store_true")
    parser.add_argument("--semgrep", action="store_true")
    parser.add_argument("--show", action="store_true", help="list the wrong answers (dev half only)")
    options = parser.parse_args()

    truth = {}
    with open(next(options.folder.glob("expectedresults*.csv")), encoding="utf-8") as file:
        for row in csv.reader(line for line in file if not line.startswith("#")):
            number = int(row[0][-5:])
            half = "dev" if number % 2 else "test"
            if options.half in ("all", half):
                truth[row[0]] = (row[1], row[2] == "true")

    flagged: dict[str, set] = defaultdict(set)
    if options.bandit:
        done = subprocess.run([sys.executable, "-m", "bandit", "-r", "-f", "json", "-q", str(options.folder / "testcode")],
                              capture_output=True, text=True)
        for item in json.loads(done.stdout)["results"]:
            flagged[Path(item["filename"]).stem].add(item["test_id"])
        table = BANDIT
    else:
        result = scan(options.folder, ScanOptions(languages={"Python"}, use_semgrep=options.semgrep))
        for finding in result.findings:
            if finding.evidence != LIKELY_FALSE:
                flagged[Path(finding.file).stem].add(finding.vuln_id)
        table = CATEGORY
        print(f"Scan time: {result.seconds} s, notes: {result.notes}")

    scores: dict[str, list[int]] = defaultdict(lambda: [0, 0, 0, 0])
    unknown = set()
    for name, (category, real) in truth.items():
        if category not in table:
            unknown.add(category)
            continue
        hit = bool(flagged[name] & table[category])
        scores[category][(0 if hit else 1) if real else (2 if hit else 3)] += 1
        if options.show and options.half == "dev" and hit != real:
            print(("missed " if real else "false alarm ") + f"{category:16}{name}")
    if unknown:
        print("Not covered by VulnWise:", sorted(unknown))
    print(f"{'category':17}{'found':>7}{'missed':>8}{'false':>7}{'clean':>7}{'precision':>11}{'recall':>8}")
    total = [0, 0, 0, 0]
    for category, row in sorted(scores.items()):
        total = [a + b for a, b in zip(total, row)]
        print(line(category, row))
    print(line("all", total))


def line(name: str, row: list[int]) -> str:
    tp, fn, fp, tn = row
    precision = f"{tp / (tp + fp):.0%}" if tp + fp else "-"
    recall = f"{tp / (tp + fn):.0%}" if tp + fn else "-"
    return f"{name:17}{tp:>7}{fn:>8}{fp:>7}{tn:>7}{precision:>11}{recall:>8}"


if __name__ == "__main__":
    main()
