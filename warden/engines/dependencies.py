"""OSV-Scanner adapter - open-source software supply-chain vulnerabilities.

``osv-scanner --json <path>`` writes JSON to stdout::

    { "results": [ {
        "source": {"path": "pyproject.lock", "type": "lockfile"},
        "packages": [ {
            "package": {"name": "requests", "version": "2.20.0",
                        "ecosystem": "PyPI"},
            "vulnerabilities": [
                { "id": "GHSA-...", "aliases": ["CVE-..."], "summary": "...",
                  "details": "...", "severity": [...], "affected": [...], ... }
            ],
            "groups": [ {"ids": [...] } ]
        } ]
    } ] }

Warden keeps the real OSV id (e.g. ``GHSA-``/``CVE-``) as ``rule_id`` and
de-duplicates aliased ids downstream so one CVE does not appear three times.
"""

from __future__ import annotations

import json
import subprocess

from ..models import Category, Confidence, Finding, Location, Severity
from ..util import run_command
from .base import BaseEngine


class OSVEngine(BaseEngine):
    name = "osv"
    display_name = "OSV-Scanner"
    default_binary = "osv-scanner"
    default_image = "ghcr.io/google/osv-scanner:latest"
    expected_exit_codes = (0, 1)

    def _collect(self, repo_path: str, cfg) -> subprocess.CompletedProcess:
        args = list(self.settings.extra_args)
        cmd = [self.binary_path or "osv-scanner", "--json", *args, repo_path]
        return run_command(cmd, cwd=repo_path, timeout=cfg.engine_timeout)

    def _read_payload(self, proc: subprocess.CompletedProcess) -> str:
        return proc.stdout

    def parse(self, payload: str) -> list:
        data = json.loads(payload)
        findings: list[Finding] = []
        for result in data.get("results") or []:
            src = result.get("source") or {}
            source_path = src.get("path") or ""
            source_type = src.get("type") or ""
            for pkg_group in result.get("packages") or []:
                pkg = pkg_group.get("package") or {}
                name = pkg.get("name") or "unknown"
                version = pkg.get("version") or "?"
                ecosystem = pkg.get("ecosystem") or ""
                for vuln in pkg_group.get("vulnerabilities") or []:
                    findings.append(
                        _vuln(source_path, source_type, name, version, ecosystem, vuln)
                    )
        return findings


def _vuln(source_path, source_type, name, version, ecosystem, vuln: dict) -> Finding:
    vid = vuln.get("id") or "OSV-UNKNOWN"
    summary = vuln.get("summary") or ""
    details = vuln.get("details") or ""
    aliases = vuln.get("aliases") or []
    severity = _osv_severity(vuln.get("severity"))
    db_specific = vuln.get("database_specific") or {}
    cvss = _cvss_from(vuln.get("severity")) or _cvss_db(db_specific)
    title = summary or f"{name} is affected by {vid}"
    loc = Location(file=_norm(source_path))
    msg = (
        (summary + (". " + details if details else ""))
        if summary
        else f"{name}@{version} ({ecosystem}) has a known vulnerability {vid}."
    )
    meta = {
        "package": name,
        "version": version,
        "ecosystem": ecosystem,
        "source": source_path,
        "source_type": source_type,
        "aliases": aliases,
        "modified": vuln.get("modified"),
        "references": [r.get("url") for r in (vuln.get("references") or [])],
    }
    return Finding(
        engine="osv",
        rule_id=vid,
        title=title,
        message=msg,
        severity=severity,
        category=Category.DEPENDENCY,
        location=loc,
        cvss=cvss,
        remediation=_fixed_version(vuln),
        confidence=Confidence.HIGH,
        metadata=meta,
    )


def _norm(path: str) -> str:
    if not path:
        return path
    p = path.replace("\\", "/")
    while p.startswith("./"):
        p = p[2:]
    return p


def _osv_severity(sev_list) -> Severity:
    sev = _cvss_from(sev_list)
    if sev is not None:
        if sev >= 9.0:
            return Severity.CRITICAL
        if sev >= 7.0:
            return Severity.HIGH
        if sev >= 4.0:
            return Severity.MEDIUM
        return Severity.LOW
    return Severity.MEDIUM


def _cvss_from(sev_list) -> float | None:
    if not sev_list:
        return None
    for entry in sev_list:
        if isinstance(entry, dict):
            typ = (entry.get("type") or "").lower()
            if typ in ("cvss_v3", "cvss_v4"):
                try:
                    return float(str(entry.get("score")).split("/")[0])
                except (TypeError, ValueError):
                    pass
    return None


def _cvss_db(db_specific: dict):
    cvss = db_specific.get("cvss")
    if isinstance(cvss, dict) and isinstance(cvss.get("score"), (int, float)):
        return float(cvss["score"])
    return None


def _fixed_version(vuln: dict) -> str | None:
    for affected in vuln.get("affected") or []:
        for rng in affected.get("ranges") or []:
            events = rng.get("events") or []
            for ev in events:
                if "fixed" in ev:
                    return (
                        f"Upgrade to version {ev['fixed']} or later. Fixes for "
                        f"{vuln.get('id')} are available."
                    )
    return "No fixed version listed; check the advisory for mitigation."


# Re-export for tests
__all__ = ["OSVEngine", "_vuln"]
