"""Makes vulnwise/data/libraries.json.gz: known security holes in npm, PyPI and Composer packages.

The source is the GitHub Advisory Database (https://github.com/github/advisory-database), which is published
under the CC BY 4.0 license. A GitHub Action runs this script every week. To run it yourself:

    git clone --depth 1 https://github.com/github/advisory-database
    python scripts/build_library_list.py advisory-database
"""

from __future__ import annotations

import gzip
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TARGET = ROOT / "vulnwise" / "data" / "libraries.json.gz"
ECOSYSTEMS = {"npm": "npm", "PyPI": "PyPI", "Packagist": "Packagist"}
LEVELS = {"CRITICAL": 3, "HIGH": 2, "MODERATE": 1, "MEDIUM": 1, "LOW": 0}


def build(database: Path) -> dict:
    result: dict[str, dict[str, list]] = {name: {} for name in ECOSYSTEMS.values()}
    for path in (database / "advisories" / "github-reviewed").rglob("*.json"):
        data = json.loads(path.read_text(encoding="utf-8"))
        if data.get("withdrawn"):
            continue
        extra = data.get("database_specific", {})
        cve = next((a for a in data.get("aliases", []) if a.startswith("CVE-")), "")
        ranges: dict[tuple[str, str], list] = {}
        for entry in data.get("affected", []):
            package = entry.get("package", {})
            system = ECOSYSTEMS.get(package.get("ecosystem", ""))
            if system is None:
                continue
            name = package["name"].lower()
            if system == "PyPI":
                name = name.replace("_", "-").replace(".", "-")
            spans = ranges.setdefault((system, name), [])
            for item in entry.get("ranges", []):
                start, end, last = "0", "", ""
                for event in item.get("events", []):
                    start = event.get("introduced", start)
                    end = event.get("fixed", end)
                    last = event.get("last_affected", last)
                spans.append([start, end, last])
            if not entry.get("ranges"):
                spans += [[version, "", version] for version in entry.get("versions", [])]
        for (system, name), spans in ranges.items():
            level = LEVELS.get(str(extra.get("severity", "")).upper(), 1)
            result[system].setdefault(name, []).append([data["id"], cve, level, data.get("summary", "")[:140], spans])
    for system in result.values():
        for problems in system.values():
            problems.sort(key=lambda p: (-p[2], p[0]))
    date = subprocess.run(["git", "-C", str(database), "log", "-1", "--format=%cs"], capture_output=True, text=True).stdout.strip()
    return {"date": date, "source": "GitHub Advisory Database, CC BY 4.0", "packages": {k: dict(sorted(v.items())) for k, v in result.items()}}


def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__)
        return 2
    data = build(Path(sys.argv[1]))
    TARGET.parent.mkdir(exist_ok=True)
    text = json.dumps(data, separators=(",", ":"), ensure_ascii=False).encode()
    with open(TARGET, "wb") as file, gzip.GzipFile(fileobj=file, mode="wb", mtime=0, filename="") as packed:
        packed.write(text)
    for system, packages in data["packages"].items():
        print(f"{system}: {len(packages)} packages, {sum(map(len, packages.values()))} problems")
    print(f"{TARGET.relative_to(ROOT)}: {TARGET.stat().st_size / 1e6:.1f} MB, from {data['date']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
