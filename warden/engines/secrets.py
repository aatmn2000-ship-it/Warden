"""Gitleaks adapter - secret / credential detection.

Expected JSON report format (written via ``--report-path``): a JSON *array* of
leak objects, e.g.::

    [{
      "RuleID": "aws-access-token",
      "Description": "AWS",
      "StartLine": 7, "EndLine": 7,
      "StartColumn": 12, "EndColumn": 33,
      "Match": "AKIA...",
      "Secret": "AKIA...",
      "File": "main.py",
      "Commit": "...", "Entropy": 3.7, "Date": "..."
    }]

Gitleaks returns exit code 1 when leaks are found, which we treat as a normal
result (it is a successful scan that *found* something).
"""

from __future__ import annotations

import json
import subprocess

from ..models import Category, Confidence, Finding, Location, Severity
from ..util import run_command
from .base import BaseEngine, make_report_path

_RULE_META = {
    # Gitleaks RuleID families commonly indicate high-value cloud/infra creds.
    "aws": "AWS credential",
    "aws-access-token": "AWS access token",
    "github": "GitHub credential",
    "github-pat": "GitHub personal access token",
    "private-key": "private key",
    "ssh": "SSH private key",
    "slack": "Slack token",
    "stripe": "Stripe API key",
    "google": "Google API key",
    "generic-api-key": "API key",
    "database": "database connection string",
}


class GitleaksEngine(BaseEngine):
    name = "gitleaks"
    display_name = "Gitleaks"
    default_binary = "gitleaks"
    default_image = "zricethezav/gitleaks:latest"
    expected_exit_codes = (0, 1)

    def _collect(self, repo_path: str, cfg) -> subprocess.CompletedProcess:
        report = make_report_path("gitleaks", ".json")
        cmd = [
            self.binary_path or "gitleaks",
            "detect",
            "--no-banner",
            "--redact",
            "--source",
            repo_path,
            "--report-format",
            "json",
            "--report-path",
            report,
        ] + self.settings.extra_args
        proc = run_command(cmd, cwd=repo_path, timeout=cfg.engine_timeout)
        proc.warden_report = report  # type: ignore[attr-defined]
        return proc

    def _read_payload(self, proc: subprocess.CompletedProcess) -> str:
        report = getattr(proc, "warden_report", None)
        if report and __import__("os").path.exists(report):
            try:
                with open(report, encoding="utf-8") as fh:
                    return fh.read()
            finally:
                __import__("os").unlink(report)
        return proc.stdout

    def parse(self, payload: str) -> list:
        data = json.loads(payload)
        if isinstance(data, dict):
            # some versions wrap output
            data = data.get("leaks") or data.get("findings") or []
        findings: list[Finding] = []
        for item in data or []:
            rule_id = str(item.get("RuleID", "unknown")).strip()
            desc = str(item.get("Description") or "").strip()
            match = str(item.get("Match") or "").strip()
            secret = str(item.get("Secret") or "").strip()
            ent = item.get("Entropy")
            severity = self._severity_for(rule_id)
            line = item.get("StartLine")
            title = self._title(rule_id, desc)
            redacted_snippet = _redact(match, secret)
            loc = Location(
                file=_norm_path(item.get("File") or ""),
                start_line=_int(line),
                end_line=_int(item.get("EndLine")),
                start_column=_int(item.get("StartColumn")),
                end_column=_int(item.get("EndColumn")),
                snippet=redacted_snippet[:400] or None,
            )
            findings.append(
                Finding(
                    engine=self.name,
                    rule_id=rule_id,
                    title=title,
                    message=(desc or title) + " (secret redacted by Warden before "
                    "reporting; treat as compromised and rotate).",
                    severity=severity,
                    category=Category.SECRETS,
                    location=loc,
                    remediation=self._remediation(rule_id),
                    confidence=Confidence.HIGH,
                    metadata={
                        "secret_redacted": True,
                        "entropy": ent,
                        "commit": item.get("Commit"),
                        "date": item.get("Date"),
                        "fingerprint": item.get("Fingerprint"),
                        "match_redacted": _redact(match, secret),
                    },
                )
            )
        return findings

    @staticmethod
    def _severity_for(rule_id: str) -> Severity:
        r = rule_id.lower()
        high_hint = any(
            k in r
            for k in (
                "aws",
                "github",
                "private",
                "ssh",
                "slack",
                "stripe",
                "google",
                "openai",
                "api",
                "token",
                "secret",
                "password",
                "database",
            )
        )
        return Severity.HIGH if high_hint else Severity.MEDIUM

    @staticmethod
    def _title(rule_id: str, desc: str) -> str:
        for key, label in _RULE_META.items():
            if key in rule_id.lower():
                return f"Possible {label} detected"
        if desc:
            return desc if len(desc) < 120 else desc[:117] + "..."
        return f"Possible secret detected ({rule_id})"

    @staticmethod
    def _remediation(rule_id: str) -> str:
        return (
            "Treat this credential as compromised. Rotate/revoke it immediately, "
            "then remove it from history and add the value to a secret manager. "
            "Consider rewriting git history or, for a GitHub repo, filing a "
            "sensitive-data exposure. Never commit secrets; load them from "
            "environment variables / a vault at runtime."
        )


def _norm_path(path: str) -> str:
    if not path:
        return ""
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


def _redact(match: str, secret: str) -> str:
    if secret and match and secret in match:
        return match.replace(secret, "REDACTED")
    return match[:200]
