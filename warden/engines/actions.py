"""zizmor adapter - GitHub Actions / CI-CD security.

``zizmor --format=json <repo>`` writes a flat JSON array of findings to stdout.
The v1 schema, per finding, is::

    {
      "ident": "template-injection",
      "desc": "code injection via template expansion",
      "url": "https://docs.zizmor.sh/audits/#template-injection",
      "determinations": {"confidence": "High", "severity": "High", ...},
      "locations": [
        { "symbolic": {"key": {"Local": {"verbatim_path": "./.github/workflows/ci.yml"}},
                        "annotation": "...", "kind": "Hidden|Primary|Related"},
          "concrete": {"location": {"start_point": {"row": 6, "column": 29},
                                    "end_point": {"row": 6, "column": 53}},
                        "feature": "..."} }
      ],
      "ignored": false, "fixes": [...]
    }

Note: zizmor's JSON rows are **0-based** (its plain/SARIF output is 1-based).
Warden converts rows to 1-based to align with SARIF and the rest of the model.
"""

from __future__ import annotations

import json
import subprocess

from ..models import Category, Confidence, Finding, Location, Severity
from ..util import run_command
from .base import BaseEngine

_SEVERITY = {
    "critical": Severity.CRITICAL,
    "high": Severity.HIGH,
    "error": Severity.HIGH,
    "medium": Severity.MEDIUM,
    "warning": Severity.MEDIUM,
    "low": Severity.LOW,
    "informational": Severity.INFO,
    "info": Severity.INFO,
}


class ZizmorEngine(BaseEngine):
    name = "zizmor"
    display_name = "zizmor"
    default_binary = "zizmor"
    default_image = "ghcr.io/woodruffw/zizmor:latest"
    expected_exit_codes = (0, 1)

    def _collect(self, repo_path: str, cfg) -> subprocess.CompletedProcess:
        args = [
            a
            for a in self.settings.extra_args
            if a not in ("--format", "--format=json", "--format=json-v1")
        ]
        # include explicit json selection unless the user overrode with their own
        cmd = [self.binary_path or "zizmor", "--format=json", *args, repo_path]
        return run_command(cmd, cwd=repo_path, timeout=cfg.engine_timeout)

    def _read_payload(self, proc: subprocess.CompletedProcess) -> str:
        return proc.stdout

    def parse(self, payload: str) -> list:
        data = json.loads(payload)
        if not isinstance(data, list):
            return []
        findings: list[Finding] = []
        for item in data:
            f = _to_finding(item)
            if f:
                findings.append(f)
        return findings


def _to_finding(item: dict) -> Finding | None:
    if "ident" in item:
        return _v1(item)
    # older/alternate shape: {"code","message","level","span":{"file","start","end"}}
    if "code" in item or "span" in item:
        return _legacy(item)
    return None


def _v1(item: dict) -> Finding:
    ident = item.get("ident") or "unknown-audit"
    desc = item.get("desc") or ident
    det = item.get("determinations") or {}
    severity = _sev(det.get("severity"))
    confidence = _conf(det.get("confidence"))
    locs = item.get("locations") or []
    primary = next(
        (loc for loc in locs if (loc.get("kind") or "").lower() == "primary"),
        (locs[0] if locs else {}),
    )
    path, row, col, feature = _location_details(primary)
    return Finding(
        engine="zizmor",
        rule_id=ident,
        title=f"{ident.replace('-', ' ').title()}: {desc}",
        message=_help(item, desc),
        severity=severity,
        category=Category.ACTIONS,
        location=Location(
            file=path, start_line=row, end_line=row, start_column=col, snippet=feature
        ),
        confidence=confidence,
        remediation=_help(item, None),
        metadata={
            "url": item.get("url"),
            "confidence": det.get("confidence"),
            "fixes": [fix.get("title") for fix in (item.get("fixes") or [])],
        },
    )


def _location_details(loc: dict):
    symbolic = loc.get("symbolic") or {}
    key = symbolic.get("key") or {}
    local = key.get("Local") or {}
    path = _norm(local.get("verbatim_path") or "")
    concrete = loc.get("concrete") or {}
    cmeta = concrete.get("location") or {}
    start = cmeta.get("start_point") or {}
    row = _int(start.get("row"))
    # zizmor JSON rows are 0-based -> convert to 1-based
    if row is not None and row >= 0:
        row = row + 1
    col = _int(start.get("column"))
    feature = concrete.get("feature")
    return path, row, col, feature


def _legacy(item: dict) -> Finding:
    code = item.get("code") or "audit"
    message = item.get("message") or code
    level = item.get("level") or ""
    span = item.get("span") or {}
    file = _norm(span.get("file") or "")
    start = span.get("start") or {}
    row = _int(start.get("line") if isinstance(start, dict) else None)
    if not row and isinstance(start, dict):
        row = _int(start.get("row"))
    return Finding(
        engine="zizmor",
        rule_id=str(code),
        title=message,
        message=message,
        severity=_sev(level),
        category=Category.ACTIONS,
        location=Location(file=file, start_line=row),
        confidence=Confidence.MEDIUM,
    )


def _help(item: dict, fallback: str | None):
    # newer versions expose structured "help"; old expose plain "help"
    if item.get("url"):
        return f"{fallback or item.get('desc') or ''}. See {item['url']}".strip()
    h = item.get("help")
    if h and isinstance(h, dict):
        for part in ("summary", "details"):
            if h.get(part):
                return h[part]
    return fallback


def _sev(v) -> Severity:
    return _SEVERITY.get((v or "").strip().lower(), Severity.MEDIUM)


def _conf(v) -> Confidence | None:
    c = (v or "").strip().lower()
    if c == "high":
        return Confidence.HIGH
    if c == "medium":
        return Confidence.MEDIUM
    if c in ("low", "unknown"):
        return Confidence.LOW
    return None


def _norm(path: str) -> str:
    if not path:
        return path
    p = path.replace("\\", "/")
    while p.startswith("./"):
        p = p[2:]
    return p


def _int(v) -> int | None:
    if v is None:
        return None
    try:
        return int(v)
    except (TypeError, ValueError):
        return None
