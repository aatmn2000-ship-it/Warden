"""Checkov adapter - infrastructure-as-code / misconfiguration scanning.

Checkov scans Terraform, CloudFormation, Kubernetes, Dockerfile, secrets in
config, and more. ``checkov -d <path> --output json --compact --quiet`` emits a
JSON *list* to stdout, one element per check type::

    [{
      "check_type": "terraform",
      "results": {
        "passed_checks": [...],
        "failed_checks": [
          {
            "check_id": "CKV_AWS_20",
            "check_name": "...",
            "file": "/abs/path/main.tf",
            "file_line_range": [13, 16],
            "repo_file_path": "/main.tf",
            "check_result": {"result": "FAILED"},
            "guideline": "https://...",
            "evaluations": {...}, "fixed_definition": "..."
          }
        ],
        "skipped_checks": [...]
      }
    }, ...]

Because some engines (like Trivy) can also produce config findings, Checkov is
mapped to the ``iaac`` category. A config-supplied secret finding may also
surface here; Checkov's native secret findings are mapped to ``secrets``.
"""

from __future__ import annotations

import json
import os
import subprocess

from ..models import Category, Confidence, Finding, Location, Severity
from ..util import run_command
from .base import BaseEngine

# Checkov failures result in a non-zero exit unless soft-fail is set; we always
# add it so that a report of failures is not mistaken for a crash.
SOFT_FAIL = "--soft-fail"


class CheckovEngine(BaseEngine):
    name = "checkov"
    display_name = "Checkov"
    default_binary = "checkov"
    default_image = "bridgecrew/checkov:latest"
    expected_exit_codes = (0, 1, 2)

    def _collect(self, repo_path: str, cfg) -> subprocess.CompletedProcess:
        args = [a for a in self.settings.extra_args if a != SOFT_FAIL]
        cmd = [
            self.binary_path or "checkov",
            "-d",
            repo_path,
            "--output",
            "json",
            "--compact",
            "--quiet",
            *args,
            SOFT_FAIL,
        ]
        return run_command(cmd, cwd=repo_path, timeout=cfg.engine_timeout)

    def _read_payload(self, proc: subprocess.CompletedProcess) -> str:
        return proc.stdout

    def parse(self, payload: str) -> list:
        try:
            data = json.loads(payload)
        except json.JSONDecodeError:
            # Newer checkov may print progress lines before/around JSON; try to
            # extract the first JSON array and parse that instead.
            data = _extract_json(payload)
        if not isinstance(data, list):
            return []
        findings: list[Finding] = []
        for report in data:
            if not isinstance(report, dict):
                continue
            check_type = report.get("check_type") or "unknown"
            results = report.get("results") or {}
            for check in results.get("failed_checks") or []:
                f = _to_finding(check, check_type)
                if f:
                    findings.append(f)
        return findings


def _to_finding(check: dict, check_type: str) -> Finding | None:
    check_id = str(check.get("check_id") or "").strip()
    if not check_id:
        return None
    name = str(check.get("check_name") or "").strip()
    file = _norm_path(check.get("repo_file_path") or check.get("file") or "")
    if not file:
        # checkov sometimes gives an absolute path only; strip repo root later
        file = _basename_only(check.get("file"))
    sev = _severity(check.get("severity"))
    line_range = check.get("file_line_range") or []
    start_line = _int(line_range[0]) if len(line_range) > 0 else None
    end_line = _int(line_range[1]) if len(line_range) > 1 else start_line
    # builtin/config secret findings are secrets, not IaC
    category = Category.SECRETS if _is_secret(check_type, check_id) else Category.IAAC
    guideline = check.get("guideline")
    return Finding(
        engine="checkov",
        rule_id=check_id,
        title=f"{name or check_id} [{check_type}]",
        message=_message(check),
        severity=sev,
        category=category,
        location=Location(
            file=file,
            start_line=start_line,
            end_line=end_line,
            snippet=_clamp(check.get("code_block")),
        ),
        remediation=(f"See guideline: {guideline}" if guideline else None),
        confidence=Confidence.MEDIUM,
        metadata={
            "check_type": check_type,
            "resource": check.get("resource"),
            "guideline": guideline,
            "check_result": (check.get("check_result") or {}).get("result"),
        },
    )


def _message(check: dict) -> str:
    name = str(check.get("check_name") or "").strip()
    resource = str(check.get("resource") or "").strip()
    if resource:
        return f"{name} (resource: {resource})"
    return name or str(check.get("check_id") or "")


def _severity(v) -> Severity:
    s = (v or "").strip().lower()
    if s in ("critical",):
        return Severity.CRITICAL
    if s in ("high",):
        return Severity.HIGH
    if s in ("medium",):
        return Severity.MEDIUM
    if s in ("low",):
        return Severity.LOW
    return Severity.MEDIUM


def _is_secret(check_type: str, check_id: str) -> bool:
    if "secret" in check_type.lower():
        return True
    return check_id.upper().startswith("CKV_SECRET")


def _norm_path(path: str) -> str:
    if not path:
        return path
    p = path.replace("\\", "/")
    while p.startswith("./"):
        p = p[2:]
    while p.startswith("/") and len(p) > 1:
        p = p[1:]
    return p


def _basename_only(path: str | None) -> str:
    if not path:
        return ""
    return os.path.basename(str(path))


def _int(v) -> int | None:
    try:
        return int(v)
    except (TypeError, ValueError):
        return None


def _clamp(code_block, limit: int = 2000) -> str | None:
    if not code_block:
        return None
    if isinstance(code_block, list):
        text = "\n".join(str(x) for x in code_block)
    else:
        text = str(code_block)
    return text if len(text) <= limit else text[:limit]


def _extract_json(payload: str):
    import re

    # Try to find a top-level JSON array spanning most of the output.
    for m in re.finditer(r"(\[.*\])", payload, re.S):
        candidate = m.group(1)
        try:
            return json.loads(candidate)
        except json.JSONDecodeError:
            continue
    raise ValueError("no JSON array found in checkov output")
