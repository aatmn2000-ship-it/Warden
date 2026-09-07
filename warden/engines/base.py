"""Base engine adapter.

Every detection engine (gitleaks, semgrep, trivy, checkov, osv-scanner, zizmor)
is wrapped in a small adapter that knows three things:

1. How to *run* the tool against a repository (local binary today).
2. How to *parse* the tool's raw output into normalized :class:`Finding`\\ s.
3. What its normalized engine/category mapping is.

Engines are deterministic detection engines; they are the source of truth.
Nothing in this layer performs AI reasoning. If a binary (or, in future, a
container runtime) is not available, the engine reports itself as *skipped* so
a scan never silently pretends a tool ran.
"""

from __future__ import annotations

import abc
import json
import os
import subprocess
import tempfile
import time
from typing import NamedTuple

from ..config import EngineSettings
from ..util import ToolError, find_binary


class EngineResult(NamedTuple):
    engine: str
    findings: list  # list[Finding]
    status: str  # "ran" | "skipped" | "error"
    skipped_reason: str | None
    error: str | None
    duration_ms: int
    stdout: str = ""


class BaseEngine(abc.ABC):
    """Base class for a repository detection engine adapter."""

    #: unique lowercase engine id (matches config key and report engine name)
    name: str = "base"
    #: human display name used in logs and reports
    display_name: str = "Base"
    #: binary name searched on PATH
    default_binary: str = "base"
    #: container image used when containerize is requested
    default_image: str = ""

    #: return codes that mean "ran normally" (e.g. gitleaks returns 1 when it
    #: finds secrets; that is a successful scan, not a crash).
    expected_exit_codes: tuple[int, ...] = (0, 1)

    def __init__(self, settings: EngineSettings | None = None):
        self.settings = settings or EngineSettings()

    # ------------------------------------------------------------- metadata --
    @property
    def binary_path(self) -> str | None:
        return find_binary(self.default_binary, explicit=self.settings.binary)

    def availability(self) -> tuple[bool, str | None]:
        """Return ``(available, reason)`` describing whether the tool can run.

        Warden v0.1 executes engines as local binaries. The config exposes a
        ``containerize`` flag for forward-compatibility (Docker image execution
        is a v0.1.x roadmap item) but a scan still requires the native binary
        to be installed today; otherwise the engine reports itself *skipped*
        rather than pretending to run.
        """
        if not self.settings.enabled:
            return False, f"engine {self.name!r} disabled in configuration"
        if self.binary_path:
            return True, None
        reason = (
            f"{self.default_binary!r} not found on $PATH. Install it "
            f"(see docs/engines.md) or point config engines.{self.name}.binary "
            f"at its location."
        )
        if self.settings.containerize:
            reason += (
                " Containerized execution (Docker) is planned but not yet "
                "wired in v0.1."
            )
        return False, reason

    # ------------------------------------------------------------------ run --
    def run(self, repo_path: str, cfg) -> EngineResult:
        """Execute the engine over ``repo_path`` and return an EngineResult."""
        available, reason = self.availability()
        if not available:
            return EngineResult(self.name, [], "skipped", reason, None, 0)

        start = time.monotonic()
        try:
            raw = self._collect(repo_path, cfg)
        except ToolError as exc:
            return EngineResult(
                self.name,
                [],
                "error",
                None,
                str(exc),
                int((time.monotonic() - start) * 1000),
            )

        if self._error_on_nonzero and raw.returncode not in self.expected_exit_codes:
            detail = (raw.stderr or raw.stdout or "").strip()
            return EngineResult(
                self.name,
                [],
                "error",
                None,
                f"{self.default_binary} exited {raw.returncode}: {detail[:500]}",
                int((time.monotonic() - start) * 1000),
                raw.stdout,
            )

        payload = self._read_payload(raw)
        try:
            findings = self.parse(payload)
        except (json.JSONDecodeError, ValueError) as exc:
            return EngineResult(
                self.name,
                [],
                "error",
                None,
                f"could not parse {self.name} output: {exc}",
                int((time.monotonic() - start) * 1000),
                raw.stdout,
            )
        return EngineResult(
            self.name,
            findings,
            "ran",
            None,
            None,
            int((time.monotonic() - start) * 1000),
            raw.stdout,
        )

    # Defaults: subclasses override as needed.
    _error_on_nonzero: bool = True

    # -------------------------------------------------------- to override ---
    @abc.abstractmethod
    def _collect(self, repo_path: str, cfg) -> subprocess.CompletedProcess:
        """Run the tool and return the subprocess result."""

    @abc.abstractmethod
    def _read_payload(self, proc: subprocess.CompletedProcess) -> str:
        """Return the raw tool output text (stdout or a report file)."""

    @abc.abstractmethod
    def parse(self, payload: str) -> list:
        """Parse raw tool output into a list of :class:`Finding`."""


# --------------------------------------------------------------- helpers ---
def load_json(payload: str) -> object:
    return json.loads(payload)


def make_report_path(engine: str, suffix: str = ".json") -> str:
    """Create an empty temp report file the engine may write into."""
    fd, path = tempfile.mkstemp(prefix=f"warden-{engine}-", suffix=suffix)
    os.close(fd)
    return path
