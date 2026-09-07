"""Builtin heuristic engine - a deterministic, dependency-free fallback.

This engine is *not* a substitute for real scanners. Its purpose is to give
Warden something auditable and useful to run even on a machine where none of
the external engines are installed, and to double-check high-confidence signal
(chiefly hard-coded credentials and obvious CI/CD / IaC mistakes) so the
pipeline is never empty of evidence.

Every check is a plain, hand-written regex/string rule. Findings produced here
are tagged ``category=heuristic`` (or the more precise category when a pattern
unambiguously identifies one) and default to low/medium confidence with a clear
"confirm manually" note. This preserves the project's core principle: scanners
(including this lightweight one) are deterministic sources of truth - there is
no LLM guesswork in v0.1.
"""

from __future__ import annotations

import os
import re
import time
from dataclasses import dataclass

from ..models import Category, Confidence, Finding, Location, Severity
from ..util import ALWAYS_IGNORE_DIRS, TEXT_EXTENSIONS
from .base import BaseEngine, EngineResult

_SECRET_VAR_RE = re.compile(
    r"(?i)((aws|amazon|azure|google|gcp|github|slack|stripe|openai|twilio|"
    r"sendgrid|mailgun|private|secret|password|passwd|token|api[_-]?key|"
    r"access[_-]?key|client[_-]?secret))\w*\s*[:=]\s*['\"]([^'\"]{6,})['\"]"
)
_AWS_ACCESS_RE = re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")
_GITHUB_PAT_RE = re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b")
_OPENAI_RE = re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_\-]{16,}\b")
_SLACK_RE = re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")
_PRIVKEY_RE = re.compile(
    r"-----BEGIN(?: (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?)PRIVATE KEY-----"
)
_MUTABLE_ACTION_RE = re.compile(r"^\s*uses:\s+([\w\-./]+@v?\d+(?:\.\d+)*)\s*$")
_WRITE_ALL_RE = re.compile(r"^\s*permissions:\s*write-all\s*$")
_PUBLIC_ACL_RE = re.compile(r"acl\s*=\s*[\"']public-read[\"']")
_OPEN_INGRESS_RE = re.compile(r"cidr_blocks\s*=\s*\[[\"']0\.0\.0\.0/0[\"']\]")
_USER_ROOT_RE = re.compile(r"^\s*USER\s+root\s*$")


@dataclass
class _Check:
    name: str
    category: Category
    severity: Severity
    confidence: Confidence
    title: str
    message: str
    remediation: str | None = None
    regex: re.Pattern | None = None
    text: str | None = None  # plain substring alternative to regex


# High-precision, low-noise credential patterns.
_CRED_CHECKS = [
    _Check(
        "aws-access-key-id",
        Category.SECRETS,
        Severity.HIGH,
        Confidence.HIGH,
        "Possible AWS Access Key ID",
        "Found a string that matches an AWS access key ID format.",
        "Rotate the key if real, remove it from source and store it in a "
        "secret manager.",
        regex=_AWS_ACCESS_RE,
    ),
    _Check(
        "github-personal-access-token",
        Category.SECRETS,
        Severity.HIGH,
        Confidence.HIGH,
        "Possible GitHub token",
        "Found a string matching a GitHub token format.",
        "Revoke and rotate; move to a secret store.",
        regex=_GITHUB_PAT_RE,
    ),
    _Check(
        "openai-api-key",
        Category.SECRETS,
        Severity.HIGH,
        Confidence.HIGH,
        "Possible OpenAI API key",
        "Found a string matching an OpenAI API key format.",
        "Rotate the key; load it from an environment variable.",
        regex=_OPENAI_RE,
    ),
    _Check(
        "slack-token",
        Category.SECRETS,
        Severity.HIGH,
        Confidence.MEDIUM,
        "Possible Slack token",
        "Found a string matching a Slack token format.",
        "Rotate the token.",
        regex=_SLACK_RE,
    ),
    _Check(
        "private-key-block",
        Category.SECRETS,
        Severity.HIGH,
        Confidence.HIGH,
        "Private key material present",
        "Found an embedded private key block in source.",
        "Remove the key from the repository and rotate it.",
        regex=_PRIVKEY_RE,
    ),
    _Check(
        "hard-coded-credential",
        Category.SECRETS,
        Severity.MEDIUM,
        Confidence.MEDIUM,
        "Possible hard-coded credential",
        "A credential-named variable is assigned an inline literal value.",
        "Replace with environment variables or a secret manager and rotate.",
        regex=_SECRET_VAR_RE,
    ),
]

# Misconfiguration checks (IAAC / Actions). Lower confidence by design.
_MISCONFIG_CHECKS = [
    _Check(
        "unpinned-action-tag",
        Category.ACTIONS,
        Severity.MEDIUM,
        Confidence.MEDIUM,
        "GitHub Action pinned to a mutable tag",
        "A third-party GitHub Action is referenced by a mutable version tag; "
        "this is a supply-chain risk.",
        "Pin actions to a full commit SHA.",
        regex=_MUTABLE_ACTION_RE,
    ),
    _Check(
        "write-all-permissions",
        Category.ACTIONS,
        Severity.MEDIUM,
        Confidence.MEDIUM,
        "Excessive workflow permissions",
        "Workflow grants write-all permissions.",
        "Scope permissions to the minimum required at job level.",
        regex=_WRITE_ALL_RE,
    ),
    _Check(
        "public-s3-acl",
        Category.IAAC,
        Severity.MEDIUM,
        Confidence.MEDIUM,
        "Publicly-readable storage",
        "Object/container ACL set to public-read.",
        "Remove public ACL and use private-by-default access.",
        regex=_PUBLIC_ACL_RE,
    ),
    _Check(
        "open-security-group",
        Category.IAAC,
        Severity.HIGH,
        Confidence.MEDIUM,
        "Ingress open to the world",
        "Security group allows inbound traffic from 0.0.0.0/0.",
        "Restrict ingress to known CIDR ranges.",
        regex=_OPEN_INGRESS_RE,
    ),
    _Check(
        "container-running-as-root",
        Category.IAAC,
        Severity.LOW,
        Confidence.LOW,
        "Container runs as root",
        "Image sets the container user to root.",
        "Create and use a non-root user.",
        regex=_USER_ROOT_RE,
    ),
]


class BuiltinEngine(BaseEngine):
    name = "builtin"
    display_name = "Warden Builtin Heuristics"
    default_binary = ""  # no external binary

    def availability(self) -> tuple[bool, str | None]:
        if not self.settings.enabled:
            return False, "disabled in configuration"
        return True, None

    def run(self, repo_path: str, cfg) -> EngineResult:
        start = time.monotonic()
        findings: list[Finding] = []
        files = _collect_source_files(repo_path)
        for rel in files:
            abs_path = os.path.join(repo_path, rel)
            findings.extend(_scan_file(abs_path, rel))
        # strip findings whose location escaped configured include/exclude
        kept = [f for f in findings if cfg.should_include(rel_target(f, repo_path))]
        kept = [f for f in kept if f.severity.rank >= cfg.min_severity.rank]
        for f in kept:
            f.severity = cfg.severity_for(f)
        return EngineResult(
            engine=self.name,
            findings=kept,
            status="ran",
            skipped_reason=None,
            error=None,
            duration_ms=int((time.monotonic() - start) * 1000),
        )

    # parse() is unused for this engine; findings come straight from run().
    def parse(self, payload: str):
        return []

    def _read_payload(self, proc):
        return ""

    def _collect(self, repo_path: str, cfg):
        raise NotImplementedError


def _collect_source_files(repo_path: str) -> list[str]:
    """Return repo-relative source files, honouring ignore dirs & text types."""
    out: list[str] = []
    for base, dirs, files in os.walk(repo_path):
        dirs[:] = [
            d for d in dirs if d not in ALWAYS_IGNORE_DIRS and not d.startswith(".")
        ]
        for f in files:
            rel = os.path.relpath(os.path.join(base, f), repo_path)
            rel = rel.replace(os.sep, "/")
            if os.path.splitext(rel)[1].lower() in TEXT_EXTENSIONS or rel.rsplit(
                "/", 1
            )[-1].upper() in ("DOCKERFILE", "MAKEFILE", "GEMFILE", "PIPFILE"):
                out.append(rel)
    return sorted(out)


def _scan_file(abs_path: str, rel: str) -> list[Finding]:
    try:
        with open(abs_path, encoding="utf-8", errors="replace") as fh:
            lines = fh.readlines()
    except OSError:
        return []
    results: list[Finding] = []
    for lineno, raw in enumerate(lines, start=1):
        line = raw.rstrip("\n")
        for check in _CRED_CHECKS + _MISCONFIG_CHECKS:
            if not check.regex:
                continue
            match = check.regex.search(line)
            if not match:
                continue
            results.append(_finding(check, rel, lineno, line, match))
    return results


def _finding(check: _Check, rel: str, lineno: int, line: str, match) -> Finding:
    snippet = line[:400]
    redacted = False
    # Secrets must never be written verbatim into reports; redact the value.
    if check.category == Category.SECRETS:
        try:
            secret = match.group(3) or match.group(0)
        except IndexError:
            secret = match.group(0)
        if secret:
            snippet = line.replace(secret, "[REDACTED]")[:400]
            redacted = True
    return Finding(
        engine="builtin",
        rule_id=check.name,
        title=check.title,
        message=check.message + " (Warden built-in heuristic - confirm manually.)",
        severity=check.severity,
        category=check.category,
        location=Location(
            file=rel, start_line=lineno, end_line=lineno, snippet=snippet
        ),
        confidence=check.confidence,
        remediation=check.remediation,
        metadata={"heuristic": True, "secret_redacted": redacted},
    )


def rel_target(finding: Finding, repo_path: str) -> str:
    if finding.location and finding.location.file:
        return finding.location.file
    return ""
