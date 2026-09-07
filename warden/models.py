"""Core data model for Warden findings.

Everything a detection engine produces is normalized into a :class:`Finding`.
One schema for all engines is the backbone of the normalizer + deduplicator and
keeps every downstream reporter (SARIF/JSON/Markdown/HTML) engine-agnostic.
"""

from __future__ import annotations

import dataclasses
from dataclasses import dataclass, field
from enum import Enum


class Severity(str, Enum):
    """A normalized, ordered severity shared by all engines."""

    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return _SEVERITY_RANK[self]

    # mypy: comparing Severity members is intentional; ignore the LSP mismatch
    # that str enums trigger.
    def __lt__(self, other: Severity) -> bool:  # type: ignore[override]
        return self.rank < other.rank

    def __le__(self, other: Severity) -> bool:  # type: ignore[override]
        return self.rank <= other.rank


_SEVERITY_RANK = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


def severity_from(value: object, fallback: Severity = Severity.MEDIUM) -> Severity:
    """Map an arbitrary engine-provided severity string to our enum.

    Tolerant to mixed casing and to words like ``error``/``warning`` that some
    engines (e.g. Semgrep, zizmor) use instead of a security-severity scale.
    """
    if isinstance(value, Severity):
        return value
    if value is None:
        return fallback
    text = str(value).strip().lower().replace("_", " ").replace("-", " ")
    mapping = {
        "critical": Severity.CRITICAL,
        "high": Severity.HIGH,
        "error": Severity.HIGH,
        "medium": Severity.MEDIUM,
        "warning": Severity.MEDIUM,
        "warn": Severity.MEDIUM,
        "moderate": Severity.MEDIUM,
        "low": Severity.LOW,
        "note": Severity.LOW,
        "info": Severity.INFO,
        "none": Severity.INFO,
    }
    # prefix matching so "high severity" and "sev: critical" still resolve
    for key in ("critical", "high", "medium", "low", "info"):
        if key in text:
            return mapping[key]
    return mapping.get(text, fallback)


class Category(str, Enum):
    """Broad category a finding belongs to.

    Categories are what let findings from different engines be grouped and
    correlated even though each engine has its own rule taxonomy.
    """

    SECRETS = "secrets"  # credentials / secrets (Gitleaks, baseline)
    CODE = "code"  # source-code SAST (Semgrep, CodeQL later)
    DEPENDENCY = "dependency"  # software composition / SCA (OSV, Trivy vuln)
    CONTAINER = "container"  # container / image (Trivy image)
    IAAC = "iaac"  # infrastructure-as-code & config (Checkov, Trivy config)
    ACTIONS = "actions"  # CI/CD & GitHub Actions (zizmor)
    HEURISTIC = "heuristic"  # deterministic built-in fallback checks
    UNKNOWN = "unknown"


class Confidence(str, Enum):
    """Normalized confidence, useful for triage and deduplication."""

    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


@dataclass
class Location:
    """A location (file + line/column range) for a finding.

    Coordinates are 1-based like SARIF/Sourcegraph conventions. Only ``file``
    is required; everything else may be unknown for engine reports that don't
    carry line numbers.
    """

    file: str
    start_line: int | None = None
    end_line: int | None = None
    start_column: int | None = None
    end_column: int | None = None
    snippet: str | None = None

    @property
    def display(self) -> str:
        if self.start_line is None:
            return self.file
        if self.end_line and self.end_line != self.start_line:
            return f"{self.file}:{self.start_line}-{self.end_line}"
        return f"{self.file}:{self.start_line}"

    def to_dict(self) -> dict:
        return dataclasses.asdict(self)


@dataclass
class Finding:
    """A single normalized finding from any engine.

    :param engine: unique engine id (``gitleaks``, ``semgrep``, ...).
    :param rule_id: the engine's own rule/check identifier.
    :param title: short human title.
    :param message: full human-readable description.
    :param severity: normalized :class:`Severity`.
    :param category: normalized :class:`Category`.
    :param location: where the finding lives in the repo.
    :param cwe: optional CWE identifier (``CWE-89``).
    :param cvss: optional CVSS base score (float 0.0 - 10.0).
    :param remediation: optional suggested remediation text (if the engine or
        rule carries one).
    :param confidence: normalized confidence when known.
    :param metadata: free-form engine-specific context (commit, entropy, ...).
    :param duplicate_of: set by the deduplicator when this finding is a
        duplicate/correlate of another (stores the representative's id).
    """

    engine: str
    rule_id: str
    title: str
    message: str
    severity: Severity = Severity.MEDIUM
    category: Category = Category.UNKNOWN
    location: Location | None = None
    cwe: str | None = None
    cvss: float | None = None
    remediation: str | None = None
    confidence: Confidence | None = None
    metadata: dict = field(default_factory=dict)
    duplicate_of: str | None = None

    def __post_init__(self) -> None:
        if isinstance(self.location, dict):
            self.location = Location(**self.location)
        if not isinstance(self.severity, Severity):
            self.severity = severity_from(self.severity)
        if not isinstance(self.category, Category):
            self.category = Category(str(self.category).lower())

    @property
    def uid(self) -> str:
        """Stable unique id used for dedup bookkeeping and cross-refs."""
        return _fingerprint(
            f"{self.engine}|{self.rule_id}|{self.location.display if self.location else '-'}|{self.message}"
        )

    @property
    def sort_key(self):
        return (
            -self.severity.rank,
            self.engine,
            self.category.value,
            self.location.display if self.location else "",
        )

    def to_dict(self) -> dict:
        d = dataclasses.asdict(self)
        d["severity"] = self.severity.value
        d["category"] = self.category.value
        d["confidence"] = self.confidence.value if self.confidence else None
        return d


@dataclass
class EngineRun:
    """Outcome of running a single engine over a repository."""

    engine: str
    display_name: str
    status: str  # "ran" | "skipped" | "error"
    findings_count: int = 0
    skipped_reason: str | None = None
    error: str | None = None
    duration_ms: int = 0


@dataclass
class ScanSummary:
    total_findings: int = 0
    after_dedup: int = 0
    removed_as_duplicates: int = 0
    by_severity: dict = field(default_factory=dict)  # severity.value -> count
    by_category: dict = field(default_factory=dict)
    by_engine: dict = field(default_factory=dict)


@dataclass
class ScanResult:
    """The complete output of a scan run."""

    repository: dict
    started_at: str
    ended_at: str
    duration_ms: int
    config: dict
    engines: list[EngineRun] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)  # normalized (pre-dedup)
    deduplicated: list[Finding] = field(default_factory=list)  # after dedup
    summary: ScanSummary | None = None

    def compute_summary(self) -> ScanSummary:
        s = ScanSummary(total_findings=len(self.findings))
        deduped = self.deduplicated or self.findings
        s.after_dedup = len(deduped)
        s.removed_as_duplicates = max(0, len(self.findings) - len(deduped))
        for f in deduped:
            sev = f.severity.value
            cat = f.category.value
            s.by_severity[sev] = s.by_severity.get(sev, 0) + 1
            s.by_category[cat] = s.by_category.get(cat, 0) + 1
            s.by_engine[f.engine] = s.by_engine.get(f.engine, 0) + 1
        self.summary = s
        return s

    def to_dict(self) -> dict:
        return {
            "repository": self.repository,
            "started_at": self.started_at,
            "ended_at": self.ended_at,
            "duration_ms": self.duration_ms,
            "config": self.config,
            "engines": [dataclasses.asdict(e) for e in self.engines],
            "summary": dataclasses.asdict(self.summary) if self.summary else None,
            "findings": [f.to_dict() for f in self.findings],
            "deduplicated": [f.to_dict() for f in self.deduplicated],
        }


def _fingerprint(text: str) -> str:
    """Stable, non-cryptographic id for dedup bookkeeping (not security)."""
    import hashlib

    return hashlib.sha1(
        text.encode("utf-8", "replace"), usedforsecurity=False
    ).hexdigest()


def findings_as_dict(findings: list[Finding]) -> list[dict]:
    return [f.to_dict() for f in findings]
