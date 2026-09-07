"""Core data models for Warden: severities, findings, scan context and results."""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any


class Severity(str, Enum):
    """Finding severity, ordered from most to least severe."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @classmethod
    def from_string(cls, value: str) -> Severity:
        try:
            return cls(value.strip().lower())
        except ValueError:
            valid = "|".join(s.value for s in cls)
            raise ValueError(f"unknown severity {value!r} (choose from {valid})")


SEVERITY_ORDER = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
    Severity.INFO: 4,
}

SEVERITY_STYLE = {
    Severity.CRITICAL: "bold red",
    Severity.HIGH: "red",
    Severity.MEDIUM: "yellow",
    Severity.LOW: "cyan",
    Severity.INFO: "dim",
}

SCORE_PENALTY = {
    Severity.CRITICAL: 25,
    Severity.HIGH: 10,
    Severity.MEDIUM: 4,
    Severity.LOW: 1,
    Severity.INFO: 0,
}


@dataclass
class Finding:
    """A single issue discovered by a scanner."""

    scanner: str
    check_id: str
    severity: Severity
    title: str
    path: str = ""
    line: int | None = None
    snippet: str = ""
    message: str = ""
    remediation: str = ""

    @property
    def location(self) -> str:
        if self.path and self.line:
            return f"{self.path}:{self.line}"
        return self.path or "-"

    @property
    def check(self) -> str:
        return f"{self.scanner}/{self.check_id}"

    def to_dict(self) -> dict[str, Any]:
        return {
            "scanner": self.scanner,
            "check_id": self.check_id,
            "severity": self.severity.value,
            "title": self.title,
            "path": self.path,
            "line": self.line,
            "snippet": self.snippet,
            "message": self.message,
            "remediation": self.remediation,
        }


@dataclass
class ScanContext:
    """Everything an individual scanner gets to work with.

    Paths are POSIX-style, relative to ``root``. ``tracked`` is the set of
    git-tracked files when the target is a git checkout, else ``None``.
    """

    root: Path
    text_files: list[str] = field(default_factory=list)
    all_files: list[str] = field(default_factory=list)
    dirs: set[str] = field(default_factory=set)
    tracked: set[str] | None = None
    git: dict[str, Any] = field(default_factory=dict)
    extras: dict[str, Any] = field(default_factory=dict)
    config: dict[str, Any] = field(default_factory=dict)

    def read_text(self, rel: str) -> str | None:
        """Read a repo-relative file as text, or ``None`` if unreadable/binary."""
        try:
            data = (self.root / rel).read_bytes()
        except OSError:
            return None
        if b"\x00" in data[:8192]:
            return None
        try:
            return data.decode("utf-8")
        except UnicodeDecodeError:
            return data.decode("utf-8", errors="replace")

    def is_tracked(self, rel: str) -> bool | None:
        if self.tracked is None:
            return None
        return rel in self.tracked

    def is_committed(self, rel: str) -> bool:
        """Best-effort answer to 'is this file committed to git?'.

        Fresh clones contain only tracked files, so when ``tracked`` is
        unknown we fall back to whether the target was cloned.
        """
        tracked = self.is_tracked(rel)
        if tracked is not None:
            return tracked
        return bool(self.config.get("cloned", False))


@dataclass
class ScanResult:
    """The complete outcome of scanning one target."""

    target: str
    source: str
    cloned: bool
    commit: str | None = None
    branch: str | None = None
    files_scanned: int = 0
    files_skipped: int = 0
    duration_s: float = 0.0
    findings: list[Finding] = field(default_factory=list)
    scanners_run: list[str] = field(default_factory=list)
    git: dict[str, Any] = field(default_factory=dict)
    health: list[dict[str, Any]] = field(default_factory=list)
    dependencies: list[dict[str, Any]] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    score: int = 100
    suppressed: int = 0
    warden_version: str = "0.1.0"
    scanned_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    def counts(self) -> dict[str, int]:
        counts = {s.value: 0 for s in Severity}
        for finding in self.findings:
            counts[finding.severity.value] += 1
        return counts

    def sorted_findings(self) -> list[Finding]:
        return sorted(
            self.findings,
            key=lambda f: (SEVERITY_ORDER[f.severity], f.path or "", f.line or 0),
        )

    def meets_threshold(self, threshold: Severity) -> bool:
        """True if any finding is at or above ``threshold`` severity."""
        limit = SEVERITY_ORDER[threshold]
        return any(SEVERITY_ORDER[f.severity] <= limit for f in self.findings)

    def to_dict(self) -> dict[str, Any]:
        return {
            "warden_version": self.warden_version,
            "scanned_at": self.scanned_at,
            "target": self.target,
            "source": self.source,
            "cloned": self.cloned,
            "commit": self.commit,
            "branch": self.branch,
            "duration_s": round(self.duration_s, 2),
            "files_scanned": self.files_scanned,
            "files_skipped": self.files_skipped,
            "scanners_run": self.scanners_run,
            "score": self.score,
            "suppressed": self.suppressed,
            "summary": self.counts(),
            "findings": [f.to_dict() for f in self.sorted_findings()],
            "git": self.git,
            "health": self.health,
            "dependencies": self.dependencies,
            "errors": self.errors,
        }


def load_toml(path: Path) -> dict[str, Any]:
    """Best-effort TOML load (py3.11+ tomllib, or tomli, else {})."""
    try:
        import tomllib
    except ModuleNotFoundError:  # Python < 3.11
        try:
            import tomli as tomllib  # type: ignore[no-redef]
        except ModuleNotFoundError:
            return {}
    try:
        with open(path, "rb") as fh:
            data = tomllib.load(fh)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}
