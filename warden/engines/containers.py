"""Trivy adapter - filesystem scanning (vulnerabilities, secrets, misconfig).

``trivy fs --format json <path>`` writes a JSON object to stdout::

    {
      "SchemaVersion": 2,
      "ArtifactName": "path",
      "Results": [
        {
          "Target": "requirements.txt",
          "Class": "lang-pkgs",
          "Type": "pip",
          "Vulnerabilities": [
            {
              "VulnerabilityID": "CVE-2021-...",
              "PkgName": "requests", "InstalledVersion": "2.20.0",
              "FixedVersion": "2.26.0", "Severity": "HIGH",
              "Title": "...", "Description": "...", "CVSS": {...}
            }
          ],
          "Misconfigurations": [
            { "ID": "DKL-DS-0001", "Title": "...", "Severity": "HIGH",
              "CauseMetadata": {"StartLine": 5, "EndLine": 9},
              "Message": "..."}
          ],
          "Secrets": [
            { "RuleID": "aws-access-key-id", "Severity": "CRITICAL",
              "Match": "...", "StartLine": 3, "EndLine": 3, "Title": "..."}
          ]
        }
      ]
    }

Targets are relative to the scanned path. Trivy does not run an AI layer; it
provides evidence that Warden normalizes into findings.
"""

from __future__ import annotations

import json
import subprocess

from ..models import Category, Confidence, Finding, Location, Severity
from ..util import run_command
from .base import BaseEngine


class TrivyEngine(BaseEngine):
    name = "trivy"
    display_name = "Trivy"
    default_binary = "trivy"
    default_image = "aquasec/trivy:latest"
    expected_exit_codes = (0, 1)

    def _collect(self, repo_path: str, cfg) -> subprocess.CompletedProcess:
        args = [
            a for a in self.settings.extra_args
            if a != "--exit-code"
        ]
        cmd = [
            self.binary_path or "trivy",
            "fs",
            "--format", "json",
            "--scanners", "vuln,secret,misconfig",
            "--no-progress",
            *args,
            repo_path,
        ]
        return run_command(cmd, cwd=repo_path, timeout=cfg.engine_timeout)

    def _read_payload(self, proc: subprocess.CompletedProcess) -> str:
        return proc.stdout

    def parse(self, payload: str) -> list:
        data = json.loads(payload)
        results = data.get("Results") or []
        findings: list[Finding] = []
        for res in results:
            target = res.get("Target") or ""
            ftype = res.get("Type") or ""
            for v in res.get("Vulnerabilities") or []:
                findings.append(_vuln_finding(target, ftype, v))
            for m in res.get("Misconfigurations") or []:
                findings.append(_misconfig_finding(target, m))
            for s in res.get("Secrets") or []:
                findings.append(_secret_finding(target, s))
        return findings


def _base_target(repo_target: str, target: str) -> str:
    """Relative the artifact target against the scanned root."""
    t = (target or "").replace("\\", "/")
    while t.startswith("./"):
        t = t[2:]
    return t


def _vuln_finding(target: str, ftype: str, v: dict) -> Finding:
    cve = v.get("VulnerabilityID") or "UNKNOWN"
    pkg = v.get("PkgName") or ""
    installed = v.get("InstalledVersion") or "?"
    fixed = v.get("FixedVersion")
    title = v.get("Title") or cve
    loc = Location(file=target)
    cvss = _pick_cvss(v.get("CVSS"))
    sev = _sev(v.get("Severity"))
    msg = (
        f"{pkg}@{installed} is vulnerable ({cve}): {title}"
        + (f". Fix by upgrading to {fixed}." if fixed else ". No fixed version "
           "listed by the advisory.")
    )
    return Finding(
        engine="trivy",
        rule_id=f"{cve}",
        title=f"{title}",
        message=msg,
        severity=sev,
        category=Category.DEPENDENCY,
        location=loc,
        cvss=cvss,
        confidence=Confidence.HIGH,
        metadata={
            "target": target,
            "package": pkg,
            "installed_version": installed,
            "fixed_version": fixed,
            "type": ftype,
            "severity_source": v.get("SeveritySource"),
            "references": v.get("References"),
        },
    )


def _misconfig_finding(target: str, m: dict) -> Finding:
    cid = m.get("ID") or "MISCONFIG"
    loc = Location(
        file=target,
        start_line=_nested(m, "CauseMetadata", "StartLine"),
        end_line=_nested(m, "CauseMetadata", "EndLine"),
    )
    return Finding(
        engine="trivy",
        rule_id=cid,
        title=(m.get("Title") or cid),
        message=(m.get("Message") or m.get("Description") or m.get("Title") or cid),
        severity=_sev(m.get("Severity")),
        category=Category.IAAC,
        location=loc,
        confidence=Confidence.MEDIUM,
        metadata={"avd_link": m.get("AVDID") or m.get("Links")},
    )


def _secret_finding(target: str, s: dict) -> Finding:
    loc = Location(
        file=target,
        start_line=_int(s.get("StartLine")),
        end_line=_int(s.get("EndLine")),
        snippet=(s.get("Match") or "")[:200] or None,
    )
    return Finding(
        engine="trivy",
        rule_id=s.get("RuleID") or "secret",
        title=(s.get("Title") or s.get("RuleID") or "Secret detected"),
        message=f"Possible secret detected by Trivy ({s.get('RuleID')}). "
                "Treat as compromised and rotate.",
        severity=_sev(s.get("Severity")),
        category=Category.SECRETS,
        location=loc,
        confidence=Confidence.HIGH,
        metadata={"secret_redacted": True},
    )


def _sev(value) -> Severity:
    s = (value or "").strip().lower()
    if s == "critical":
        return Severity.CRITICAL
    if s == "high":
        return Severity.HIGH
    if s == "medium":
        return Severity.MEDIUM
    if s == "low":
        return Severity.LOW
    return Severity.MEDIUM


def _pick_cvss(cvss) -> float | None:
    if not isinstance(cvss, dict):
        return None
    for source in ("nvd", "ghsa", "redhat", "cvss", "vendor"):
        entry = cvss.get(source)
        if isinstance(entry, dict):
            if isinstance(entry.get("V3Score"), (int, float)):
                return float(entry["V3Score"])
            if isinstance(entry.get("V2Score"), (int, float)):
                return float(entry["V2Score"])
    return None


def _nested(obj: dict, *keys) -> int | None:
    cur = obj
    for k in keys:
        if not isinstance(cur, dict):
            return None
        cur = cur.get(k)
    return _int(cur)


def _int(v) -> int | None:
    try:
        return int(v)
    except (TypeError, ValueError):
        return None
