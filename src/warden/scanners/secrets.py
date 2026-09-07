"""Detect hardcoded secrets, tokens, API keys and credentials in file contents."""
from __future__ import annotations

import re

from ..models import Finding, ScanContext, Severity

NAME = "secrets"
DESCRIPTION = "Detect hardcoded secrets, tokens, API keys and credentials"

# (check_id, title, severity, regex) — matched values are always redacted.
RULES: list[tuple[str, str, Severity, str]] = [
    ("aws-access-key", "AWS access key ID", Severity.HIGH,
     r"\b(AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b"),
    ("aws-secret-key", "Possible AWS secret key", Severity.HIGH,
     r"(?i)aws(.{0,20})?['\"][0-9a-zA-Z/+=]{40}['\"]"),
    ("github-token", "GitHub token", Severity.CRITICAL,
     r"\b(ghp_[A-Za-z0-9]{36,}|gho_[A-Za-z0-9]{36,}|ghu_[A-Za-z0-9]{36,}"
     r"|ghs_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{20,})\b"),
    ("gitlab-token", "GitLab token", Severity.CRITICAL,
     r"\b(glpat-[A-Za-z0-9_\-]{20,})\b"),
    ("slack-token", "Slack token", Severity.HIGH,
     r"\b(xox[baprs]-[A-Za-z0-9\-]{10,})\b"),
    ("slack-webhook", "Slack webhook URL", Severity.HIGH,
     r"https://hooks\.slack\.com/services/[A-Za-z0-9/_\-]{20,}"),
    ("stripe-key", "Stripe API key", Severity.HIGH,
     r"\b(sk_live_[A-Za-z0-9]{10,}|rk_live_[A-Za-z0-9]{10,}|sk_test_[A-Za-z0-9]{10,})\b"),
    ("openai-key", "OpenAI API key", Severity.HIGH,
     r"\b(sk-[A-Za-z0-9]{32,})\b"),
    ("anthropic-key", "Anthropic API key", Severity.HIGH,
     r"\b(sk-ant-[A-Za-z0-9_\-]{20,})\b"),
    ("google-api-key", "Google API key", Severity.HIGH,
     r"\b(AIza[0-9A-Za-z_\-]{35})\b"),
    ("sendgrid-key", "SendGrid API key", Severity.HIGH,
     r"\b(SG\.[A-Za-z0-9_\-]{22,}\.[A-Za-z0-9_\-]{20,})\b"),
    ("twilio-key", "Twilio API key", Severity.HIGH,
     r"\b(SK[0-9a-fA-F]{32})\b"),
    ("npm-token", "npm access token", Severity.HIGH,
     r"\b(npm_[A-Za-z0-9]{24,})\b"),
    ("pypi-token", "PyPI API token", Severity.HIGH,
     r"\b(pypi-[A-Za-z0-9_\-]{20,})\b"),
    ("discord-webhook", "Discord webhook URL", Severity.HIGH,
     r"https://discord(?:app)?\.com/api/webhooks/[0-9]+/[A-Za-z0-9_\-]+"),
    ("telegram-bot-token", "Telegram bot token", Severity.MEDIUM,
     r"\b([0-9]{8,12}:[A-Za-z0-9_\-]{30,})\b"),
    ("private-key", "Private key block", Severity.CRITICAL,
     r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY(?: BLOCK)?-----"),
    ("jwt", "JSON Web Token", Severity.MEDIUM,
     r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b"),
    ("connection-string", "Database connection string with credentials", Severity.HIGH,
     r"(?i)\b(mongodb(?:\+srv)?|postgres(?:ql)?|mysql|mariadb|redis|amqp)://"
     r"[^/\s:]+:[^/\s@]+@[^\s'\"]+"),
    ("basic-auth-url", "Credentials embedded in URL", Severity.MEDIUM,
     r"(?i)\bhttps?://[^/\s:@]+:[^/\s@]+@[^\s'\"]+"),
    ("generic-secret", "Hardcoded secret/password assignment", Severity.MEDIUM,
     r"(?i)\b(api[_-]?key|api[_-]?secret|secret[_-]?key|access[_-]?token|"
     r"auth[_-]?token|client[_-]?secret|db[_-]?password|database[_-]?password|"
     r"passwd|pwd|password)\b\s*[:=]\s*['\"][^'\"]{4,}['\"]"),
]

_COMPILED = [(cid, title, sev, re.compile(rx)) for cid, title, sev, rx in RULES]

PLACEHOLDER_RES = [
    re.compile(p, re.IGNORECASE)
    for p in (
        r"changeme", r"example", r"placeholder", r"sample", r"dummy",
        r"\bxxx+\b", r"\*\*\*", r"\.\.\.", r"\byour[-_ ]", r"[-_]here\b", r"[<>]",
        r"your[-_ ]?(key|token|secret|password)",
        r"\btest\b", r"\bdemo\b", r"asdf", r"12345", r"password123", r"qwerty",
    )
]

MAX_FINDINGS_PER_FILE = 20


def _looks_like_placeholder(value: str) -> bool:
    return any(rx.search(value) for rx in PLACEHOLDER_RES)


def _redact(secret: str) -> str:
    secret = secret.strip()
    if len(secret) <= 4:
        return "***"
    return f"{secret[:4]}***REDACTED***"


def run(ctx: ScanContext) -> list[Finding]:
    findings: list[Finding] = []
    truncated_files = 0
    for rel in ctx.text_files:
        text = ctx.read_text(rel)
        if text is None:
            continue
        per_file = 0
        capped = False
        for lineno, raw_line in enumerate(text.splitlines(), 1):
            line = raw_line if len(raw_line) <= 2000 else raw_line[:2000]
            for check_id, title, severity, regex in _COMPILED:
                for match in regex.finditer(line):
                    secret = match.group(0)
                    if _looks_like_placeholder(secret):
                        continue
                    redacted = _redact(secret)
                    snippet = line.replace(secret, redacted).strip()[:220]
                    findings.append(
                        Finding(
                            scanner=NAME,
                            check_id=check_id,
                            severity=severity,
                            title=title,
                            path=rel,
                            line=lineno,
                            snippet=snippet,
                            message=f"Possible {title.lower()} found in {rel}:{lineno}.",
                            remediation=(
                                "Revoke/rotate the credential immediately, purge it from "
                                "git history, and move it to environment variables or a "
                                "secret manager."
                            ),
                        )
                    )
                    per_file += 1
                    if per_file >= MAX_FINDINGS_PER_FILE:
                        capped = True
                        break
                if capped:
                    break
            if capped:
                truncated_files += 1
                break
    if truncated_files:
        ctx.extras["secrets_truncated_files"] = truncated_files
    return findings
