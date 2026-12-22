"""Compare VulnWise with the labeled files in corpus/.

Every line that should be reported ends with a comment such as  # EXPECT: sqli
Any other report is counted as a false alarm. Add --semgrep to include the second opinion of Semgrep. Findings marked "Likely false positive" do not count.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from vulnwise.core.models import LIKELY_FALSE    # noqa: E402
from vulnwise.core.scanner import ScanOptions, scan  # noqa: E402

LANGUAGES = {"python": "Python", "javascript": "JavaScript", "php": "PHP"}


def label_of(path: Path) -> str:
    return path.relative_to(ROOT).as_posix() if path.is_relative_to(ROOT) else str(path)


def evaluate(corpus: Path = ROOT / "corpus") -> dict:
    """Returns {language: {"found": [...], "missed": [...], "false": [...]}}"""
    scores = {}
    for folder, language in LANGUAGES.items():
        found, missed, false = [], [], []
        for kind in ("vulnerable", "safe"):
            base = corpus / folder / kind
            expected = set()
            for path in base.rglob("*"):
                if path.is_file() and "__pycache__" not in path.parts:
                    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
                        for vuln in re.findall(r"EXPECT: (\w+)", line):
                            expected.add((path.relative_to(base).as_posix(), number, vuln))
            # Python programs are scanned one by one, because checks such as CSRF look at a whole project.
            alone = folder == "python"
            reported = set()
            for path in sorted(base.iterdir()) if alone else [base]:
                prefix = path.name + "/" if alone and path.is_dir() else ""
                result = scan(path, ScanOptions(use_semgrep="--semgrep" in sys.argv))
                for note in result.notes:
                    print(f"note for {label_of(path)}: {note}")
                for f in result.findings:
                    if f.evidence != LIKELY_FALSE:
                        reported.add((prefix + f.file, f.line, f.vuln_id))
            label = f"{folder}/{kind}/"
            found += [(label + f, n, v) for f, n, v in sorted(expected & reported)]
            missed += [(label + f, n, v) for f, n, v in sorted(expected - reported)]
            false += [(label + f, n, v) for f, n, v in sorted(reported - expected)]
        scores[language] = {"found": found, "missed": missed, "false": false}
    return scores


def main() -> int:
    scores = evaluate()
    print(f"{'language':12}{'found':>7}{'missed':>8}{'false':>7}{'precision':>11}{'recall':>8}")
    for language, score in scores.items():
        tp, fn, fp = len(score["found"]), len(score["missed"]), len(score["false"])
        print(f"{language:12}{tp:>7}{fn:>8}{fp:>7}{tp / max(tp + fp, 1):>11.0%}{tp / max(tp + fn, 1):>8.0%}")
    for kind in ("missed", "false"):
        for score in scores.values():
            for file, line, vuln in score[kind]:
                print(f"{'missed     ' if kind == 'missed' else 'false alarm'} {vuln:10} {file}:{line}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
