"""Semgrep adapter - source-code SAST.

Expected output is ``semgrep scan --json`` (written to stdout). The relevant
structure is::

    {
      "results": [
        {
          "check_id": "python.lang.security.audit.eval-usage.eval-usage",
          "path": "src/app.py",
          "start": {"line": 12, "col": 5},
          "end":   {"line": 12, "col": 9},
          "extra": {
            "message": "...", "severity": "WARNING", "lines": "...",
            "metadata": {"cwe": ["CWE-95"], ...},
            "fix": "..."
          }
        }
      ],
      "errors": [ ... ]
    }

Semgrep emits a *separate* result per match; Warden's normalizer/deduplicator
then collapses correlated results so that the final report is action-oriented.
"""

from __future__ import annotations

import json
import subprocess

from ..models import Category, Confidence, Finding, Location, Severity
from ..util import run_command
from .base import BaseEngine

# Rules pulled by default when no explicit --config is supplied. Teams running
# fully offline (or with their own policy rules) should set
# engines.semgrep.extra_args in the config (e.g. ["--config", "path/to/rules"]).
DEFAULT_SEMGREP_CONFIG = "auto"


class SemgrepEngine(BaseEngine):
    name = "semgrep"
    display_name = "Semgrep"
    default_binary = "semgrep"
    default_image = "returntocorp/semgrep:latest"
    expected_exit_codes = (0, 1)

    def _collect(self, repo_path: str, cfg) -> subprocess.CompletedProcess:
        args = list(self.settings.extra_args)
        if not args:
            args = ["--config", DEFAULT_SEMGREP_CONFIG]
        cmd = [self.binary_path or "semgrep", "scan", "--json", *args, repo_path]
        return run_command(cmd, cwd=repo_path, timeout=cfg.engine_timeout)

    def _read_payload(self, proc: subprocess.CompletedProcess) -> str:
        return proc.stdout

    def parse(self, payload: str) -> list:
        data = json.loads(payload)
        results = data.get("results") or []
        findings: list[Finding] = []
        for r in results:
            check_id = str(r.get("check_id") or "").strip()
            if not check_id:
                continue
            path = _norm_path(r.get("path") or "")
            if not path:
                continue
            extra = r.get("extra") or {}
            metadata = extra.get("metadata") or {}
            start = r.get("start") or {}
            end = r.get("end") or {}
            severity = _map_severity(extra.get("severity"))
            cwes = metadata.get("cwe") or []
            cwe = None
            if isinstance(cwes, list) and cwes:
                cwe = str(cwes[0])
            elif isinstance(cwes, str):
                cwe = cwes
            lines = extra.get("lines") or None
            findings.append(
                Finding(
                    engine=self.name,
                    rule_id=check_id,
                    title=_short_title(check_id),
                    message=(
                        (extra.get("message") or "").strip() or _short_title(check_id)
                    ),
                    severity=severity,
                    category=Category.CODE,
                    location=Location(
                        file=path,
                        start_line=_int(start.get("line")),
                        end_line=_int(end.get("line")),
                        start_column=_int(start.get("col")),
                        end_column=_int(end.get("col")),
                        snippet=_clamp(lines),
                    ),
                    cwe=_ensure_cwe_prefix(cwe),
                    confidence=Confidence.MEDIUM,
                    remediation=extra.get("fix"),
                    metadata={
                        "semgrep_rule_url": metadata.get("semgrep.dev")
                        or metadata.get("source"),
                        "rule_name": check_id.rsplit(".", 1)[-1],
                    },
                )
            )
        return findings


def _norm_path(path: str) -> str:
    if not path:
        return path
    p = path.replace("\\", "/")
    while p.startswith("./"):
        p = p[2:]
    while p.startswith("/"):
        p = p[1:]
    return p


def _int(v) -> int | None:
    try:
        return int(v)
    except (TypeError, ValueError):
        return None


def _map_severity(value) -> Severity:
    s = (value or "").strip().lower()
    if s in ("error", "critical", "high"):
        return Severity.HIGH
    if s in ("warning", "medium", "moderate"):
        return Severity.MEDIUM
    if s in ("info", "note", "low"):
        return Severity.LOW
    return Severity.MEDIUM


def _short_title(check_id: str) -> str:
    last = check_id.rsplit(".", 1)[-1]
    return last.replace("-", " ").replace("_", " ").strip().capitalize() or check_id


def _ensure_cwe_prefix(cwe: str | None) -> str | None:
    if not cwe:
        return None
    if cwe.upper().startswith("CWE"):
        return cwe
    return f"CWE-{cwe.lstrip('CWE-').strip()}"


def _clamp(text: str | None, limit: int = 4000) -> str | None:
    if not text:
        return None
    return text if len(text) <= limit else text[:limit]
