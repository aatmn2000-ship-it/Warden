"""Flag sensitive, junk, oversized or accidentally committed files."""
from __future__ import annotations

import re
from os.path import basename

from ..models import Finding, ScanContext, Severity

NAME = "hygiene"
DESCRIPTION = "Flag sensitive, junk, oversized or accidentally committed files"

ENV_RE = re.compile(r"(^|/)\.env(\..*)?$")
KEY_RES = [
    re.compile(p, re.IGNORECASE)
    for p in (r"\.pem$", r"\.key$", r"\.p12$", r"\.pfx$", r"\.jks$", r"\.keystore$",
              r"(^|/)id_rsa([^./]*)$", r"\.ppk$")
]
CRED_RES = [
    re.compile(p, re.IGNORECASE)
    for p in (r"(^|/)credentials?[^/]*\.json$", r"(^|/)\.npmrc$", r"(^|/)\.pypirc$",
              r"(^|/)\.?netrc$", r"\.tfstate$", r"\.tfvars$", r"(^|/)secrets?\.ya?ml$",
              r"(^|/)service-?account[^/]*\.json$", r"(^|/)\.git-credentials$")
]
DUMP_RES = [re.compile(p, re.IGNORECASE) for p in
            (r"\.sql$", r"\.dump$", r"\.bak$", r"\.backup$", r"\.orig$", r"\.rej$")]
LOG_RES = [re.compile(p, re.IGNORECASE) for p in (r"\.log$",)]
JUNK_BASENAMES = {".ds_store", "thumbs.db", "desktop.ini"}
SWAP_RES = [re.compile(p) for p in (r"\.swp$", r"\.swo$", r"~$")]
PYC_RES = [re.compile(p) for p in (r"(^|/)__pycache__/", r"\.pyc$", r"\.pyo$")]
BINARY_RES = [re.compile(p, re.IGNORECASE) for p in
              (r"\.exe$", r"\.dll$", r"\.so$", r"\.dylib$", r"\.bin$", r"\.o$", r"\.obj$")]
VENDOR_DIRS = ("node_modules/", ".venv/", "venv/", "env/", ".tox/")
BUILD_DIRS = ("dist/", "build/", "target/", ".next/", "out/", "coverage/")

HUGE_BYTES = 50 * 1024 * 1024  # GitHub refuses pushes with files > 100 MB


def _human_size(num: int) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if num < 1024 or unit == "GB":
            return f"{num:.1f} {unit}" if unit != "B" else f"{num} B"
        num /= 1024
    return f"{num} B"


def _under_any(rel: str, prefixes: tuple[str, ...]) -> str | None:
    lowered = rel.lower()
    for prefix in prefixes:
        if lowered == prefix.rstrip("/") or lowered.startswith(prefix) or f"/{prefix}" in f"/{lowered}":
            return prefix
    return None


def run(ctx: ScanContext) -> list[Finding]:
    findings: list[Finding] = []
    if not ctx.all_files:
        findings.append(Finding(
            scanner=NAME, check_id="empty-repository", severity=Severity.INFO,
            title="Repository is empty",
            message="The repository contains no files at all.",
            remediation="Add project files — or archive the repository if abandoned."))
        return findings

    try:
        large_mb = float(ctx.config.get("large_file_mb", 5.0))
    except (TypeError, ValueError):
        large_mb = 5.0
    large_bytes = int(large_mb * 1024 * 1024)

    vendor_reported: set[str] = set()
    build_reported: set[str] = set()

    for rel in ctx.all_files:
        committed = ctx.is_committed(rel)
        base = basename(rel).lower()
        category_matched = False

        if ENV_RE.search(rel):
            category_matched = True
            if committed:
                findings.append(Finding(
                    scanner=NAME, check_id="committed-env-file", severity=Severity.CRITICAL,
                    title="Environment file committed to git", path=rel,
                    message=f"{rel} is committed and usually contains real secrets.",
                    remediation="Remove it from git history, rotate any exposed credentials, "
                                "and keep only a checked-in .env.example."))
            else:
                findings.append(Finding(
                    scanner=NAME, check_id="local-env-file", severity=Severity.LOW,
                    title="Local environment file present", path=rel,
                    message=f"{rel} exists locally; make sure it stays out of git.",
                    remediation="Add it to .gitignore and never commit it."))
        elif any(rx.search(rel) for rx in KEY_RES):
            category_matched = True
            findings.append(Finding(
                scanner=NAME, check_id="private-key-file",
                severity=Severity.CRITICAL if committed else Severity.HIGH,
                title="Private key file " + ("committed" if committed else "present"), path=rel,
                message=f"{rel} looks like a private key and "
                        + ("is committed to git." if committed else "is sitting in the repo directory."),
                remediation="Delete it from the repo/history, revoke the key, and use a secret manager."))
        elif any(rx.search(rel) for rx in CRED_RES):
            category_matched = True
            findings.append(Finding(
                scanner=NAME, check_id="credential-file",
                severity=Severity.HIGH if committed else Severity.MEDIUM,
                title="Credential file " + ("committed" if committed else "present"), path=rel,
                message=f"{rel} looks like a credential/config file and "
                        + ("is committed to git." if committed else "is sitting in the repo directory."),
                remediation="Keep credentials out of the repo; use environment variables or a vault."))

        if category_matched:
            pass  # sensitive files skip the lesser checks below (size still applies)
        elif any(rx.search(rel) for rx in DUMP_RES):
            findings.append(Finding(
                scanner=NAME, check_id="data-dump-file",
                severity=Severity.MEDIUM if committed else Severity.LOW,
                title="Database dump/backup file", path=rel,
                message=f"{rel} looks like a data dump or backup.",
                remediation="Do not commit dumps; they often contain production data."))
        elif base in JUNK_BASENAMES:
            if committed:
                findings.append(Finding(
                    scanner=NAME, check_id="junk-file-committed", severity=Severity.LOW,
                    title="OS junk file committed", path=rel,
                    message=f"{rel} is OS noise that should not be committed.",
                    remediation="Remove it and add OS junk patterns to .gitignore."))
        elif any(rx.search(rel) for rx in SWAP_RES):
            if committed:
                findings.append(Finding(
                    scanner=NAME, check_id="editor-swap-committed", severity=Severity.LOW,
                    title="Editor swap/backup file committed", path=rel,
                    message=f"{rel} is editor noise that should not be committed.",
                    remediation="Remove it and ignore editor swap files."))
        elif any(rx.search(rel) for rx in LOG_RES):
            if committed:
                findings.append(Finding(
                    scanner=NAME, check_id="log-file-committed", severity=Severity.LOW,
                    title="Log file committed", path=rel,
                    message=f"{rel} is a committed log file; logs can leak secrets.",
                    remediation="Remove it and ignore *.log files."))
        elif any(rx.search(rel) for rx in PYC_RES):
            if committed:
                findings.append(Finding(
                    scanner=NAME, check_id="bytecode-committed", severity=Severity.LOW,
                    title="Python bytecode committed", path=rel,
                    message=f"{rel} is compiled bytecode; it should not be committed.",
                    remediation="Remove it and ignore __pycache__/ and *.pyc."))
        elif any(rx.search(rel) for rx in BINARY_RES):
            if committed:
                findings.append(Finding(
                    scanner=NAME, check_id="binary-committed", severity=Severity.LOW,
                    title="Compiled binary committed", path=rel,
                    message=f"{rel} is a compiled binary; binaries are hard to review.",
                    remediation="Build binaries in CI/releases instead of committing them."))

        vendor = _under_any(rel, VENDOR_DIRS)
        if vendor and vendor not in vendor_reported and committed:
            vendor_reported.add(vendor)
            findings.append(Finding(
                scanner=NAME, check_id="dependencies-committed", severity=Severity.MEDIUM,
                title=f"Dependency directory committed ({vendor.rstrip('/')})", path=rel,
                message=f"Files under {vendor} are committed; dependency trees bloat the repo.",
                remediation="Remove the directory from git and ignore it; reinstall from the lockfile."))
        build_dir = _under_any(rel, BUILD_DIRS)
        if build_dir and build_dir not in build_reported and committed:
            build_reported.add(build_dir)
            findings.append(Finding(
                scanner=NAME, check_id="build-output-committed", severity=Severity.LOW,
                title=f"Build output committed ({build_dir.rstrip('/')})", path=rel,
                message=f"Files under {build_dir} look like generated build output.",
                remediation="Build in CI instead; ignore generated output directories."))

        # Size check applies to every file.
        try:
            size = (ctx.root / rel).stat().st_size
        except OSError:
            continue
        if size >= HUGE_BYTES:
            findings.append(Finding(
                scanner=NAME, check_id="huge-file",
                severity=Severity.HIGH if committed else Severity.MEDIUM,
                title=f"Very large file ({_human_size(size)})", path=rel,
                message=f"{rel} is {_human_size(size)}; GitHub blocks files over 100 MB.",
                remediation="Move it to Git LFS or external storage."))
        elif size >= large_bytes:
            findings.append(Finding(
                scanner=NAME, check_id="large-file",
                severity=Severity.MEDIUM if committed else Severity.LOW,
                title=f"Large file ({_human_size(size)})", path=rel,
                message=f"{rel} is {_human_size(size)} (threshold {large_mb:g} MB).",
                remediation="Consider Git LFS for large assets."))
    return findings
