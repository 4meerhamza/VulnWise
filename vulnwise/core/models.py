"""The data that moves through VulnWise.

Every engine reports problems in the same shape, a `Finding`. The rest of the
app (scoring, AI, reports, GUI) only knows about Findings, so a new engine can
be added without changing anything else.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import asdict, dataclass, field

# How sure the scanner is that a finding is real.
LIKELY = "Likely"
POTENTIAL = "Potential"
LIKELY_FALSE = "Likely false positive"
EVIDENCE_ORDER = {LIKELY: 0, POTENTIAL: 1, LIKELY_FALSE: 2}

# How bad the problem would be if it is real.
HIGH, MEDIUM, LOW = "High", "Medium", "Low"
SEVERITY_ORDER = {HIGH: 0, MEDIUM: 1, LOW: 2}

# What the person using the app decided about a finding.
UNREVIEWED, VERIFIED, DISMISSED = "Unreviewed", "Verified", "Dismissed"


@dataclass(frozen=True)
class Step:
    """One stop on the path that untrusted data takes through the code."""

    file: str
    line: int
    code: str
    label: str


@dataclass
class Finding:
    vuln_id: str                 # key into catalog.CATALOG, e.g. "sqli"
    file: str                    # path relative to the scanned project
    line: int
    language: str
    severity: str
    evidence: str
    message: str                 # what was found, in one or two sentences
    engines: list[str] = field(default_factory=list)
    steps: list[Step] = field(default_factory=list)
    path_reconstructed: bool = False
    protections: list[str] = field(default_factory=list)
    context: list[tuple[int, str]] = field(default_factory=list)
    helper_code: list[Step] = field(default_factory=list)
    fix: str = ""                # used instead of the general advice, when set
    example: str = ""
    fingerprint: str = ""
    id: str = ""
    status: str = UNREVIEWED
    ai: dict | None = None

    @property
    def code_line(self) -> str:
        for number, text in self.context:
            if number == self.line:
                return text.strip()
        return ""

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict) -> "Finding":
        data = dict(data)
        data["steps"] = [Step(**s) for s in data.get("steps", [])]
        data["helper_code"] = [Step(**s) for s in data.get("helper_code", [])]
        data["context"] = [tuple(c) for c in data.get("context", [])]
        return cls(**data)


@dataclass
class ScanResult:
    project: str                 # full path that was scanned
    name: str                    # short name shown in the app
    started: str                 # ISO time
    seconds: float = 0.0
    files_scanned: dict[str, int] = field(default_factory=dict)  # language -> count
    findings: list[Finding] = field(default_factory=list)
    ignored: int = 0             # findings silenced by a comment in the code
    notes: list[str] = field(default_factory=list)   # things the user should know
    engines: list[str] = field(default_factory=list)
    scan_id: int | None = None
    libraries_from: str = ""     # date of the list of known security holes
    kind: int = 1                # how fingerprints were made; scans of different kinds cannot be compared

    @property
    def total_files(self) -> int:
        return sum(self.files_scanned.values())

    def to_dict(self) -> dict:
        data = asdict(self)
        data["findings"] = [f.to_dict() for f in self.findings]
        return data

    @classmethod
    def from_dict(cls, data: dict) -> "ScanResult":
        data = dict(data)
        data["findings"] = [Finding.from_dict(f) for f in data.get("findings", [])]
        return cls(**data)


FINGERPRINT_KIND = 2             # 2: since version 1.0.2, with the path of the data and the function around it


def make_fingerprint(vuln_id: str, file: str, code: str, occurrence: int, around: tuple[str, ...] = ()) -> str:
    """An ID that stays the same when lines above the finding are added or removed.

    It uses the code itself instead of the line number, so a finding can be recognised again in the next scan.
    `around` holds the evidence, the path of the data and the start of the function. A decision such as "not a problem" is
    stored under this ID, so it must not be carried over to the same line in another place or with other data.
    """
    raw = "|".join([vuln_id, file, *(re.sub(r"\s+", " ", part).strip() for part in (code, *around)), str(occurrence)])
    return hashlib.sha256(raw.encode("utf-8", "replace")).hexdigest()[:20]
