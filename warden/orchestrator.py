"""Scan orchestrator.

Runs the deterministic Warden v0.1 pipeline over a repository:

    acquire repo -> run engines -> normalize/path-filter -> enrich
                 -> deduplicate -> ScanResult

This module is deliberately engine-agnostic: every stage operates on the
:class:`~warden.models.Finding` model, so adding an engine is a matter of
writing one adapter, not touching the pipeline.
"""

from __future__ import annotations

import os
import time

from .config import EngineSettings, WardenConfig, default_config
from .engines import EngineResult, instantiate_engines
from .intelligence import DedupEngine, enrich_snippets
from .models import EngineRun, Finding, Location, ScanResult
from .repository import Repository


def scan(
    target: str,
    *,
    config: WardenConfig | None = None,
    workdir: str | None = None,
    ref: str | None = None,
    discover_config: bool = True,
) -> ScanResult:
    """Run a full scan against a GitHub URL or local repository path."""
    repo = Repository.from_target(target, workdir=workdir, fetch=True, ref=ref)
    try:
        cfg = config
        if cfg is None and discover_config:
            cfg = WardenConfig.discover_in(repo.path) or default_config()
        if cfg is None:
            cfg = default_config()
        return _run(repo, cfg)
    finally:
        repo.release()


def _run(repo: Repository, cfg: WardenConfig) -> ScanResult:
    started_at = _now()
    start_wall = time.monotonic()
    repo_path = repo.path
    engines = instantiate_engines(cfg.engines)

    engine_runs: list[EngineRun] = []
    raw_findings: list[Finding] = []

    for adapter in engines:
        settings = cfg.engines.get(adapter.name)
        if settings is None:
            # A config listing only some engines should not silently disable the
            # rest; omit an engine from the table and it uses defaults. The
            # builtin fallback honours cfg.builtin_heuristics.
            if adapter.name == "builtin" and not cfg.builtin_heuristics:
                settings = EngineSettings(enabled=False)
            else:
                settings = EngineSettings()
        if not settings.enabled:
            engine_runs.append(
                EngineRun(
                    engine=adapter.name,
                    display_name=adapter.display_name,
                    status="skipped",
                    skipped_reason="disabled in configuration",
                )
            )
            continue
        res: EngineResult = adapter.run(repo_path, cfg)
        contributed: list[Finding] = []
        if res.status == "ran":
            for f in res.findings:
                if not _relativize(f, repo_path):
                    continue
                if not cfg.should_include(f.location.file if f.location else ""):
                    continue
                # apply configured severity override then min-severity threshold
                f.severity = cfg.severity_for(f)
                if f.severity.rank < cfg.min_severity.rank:
                    continue
                contributed.append(f)
        engine_runs.append(
            EngineRun(
                engine=adapter.name,
                display_name=adapter.display_name,
                status=res.status,
                findings_count=len(contributed),
                skipped_reason=res.skipped_reason,
                error=res.error,
                duration_ms=res.duration_ms,
            )
        )
        raw_findings.extend(contributed)

    # context enrichment + cross-check with on-disk source
    raw_findings = enrich_snippets(raw_findings, repo_path, context=cfg.context_lines)
    representatives, duplicates = DedupEngine.deduplicate(raw_findings)

    duration_ms = int((time.monotonic() - start_wall) * 1000)
    result = ScanResult(
        repository=repo.info,
        started_at=started_at,
        ended_at=_now(),
        duration_ms=duration_ms,
        config=cfg.to_dict(),
        engines=engine_runs,
        findings=raw_findings,
        deduplicated=representatives,
    )
    result.compute_summary()
    return result


def _relativize(finding: Finding, repo_path: str) -> bool:
    """Make a finding's location repo-relative; drop it if it escapes the repo.

    Returns True if the finding should be kept.
    """
    loc = finding.location
    if loc is None:
        # a location-less finding (rare, e.g. osv with missing manifest path) is
        # still kept, but tagged so reporters can present it repository-wide.
        finding.location = Location(file="")
        return True
    raw = (loc.file or "").replace(os.sep, "/")
    if raw.startswith("./"):
        raw = raw[2:]
    root = repo_path.rstrip("/") + "/"
    # absolute path inside the checkout -> relative
    if os.path.isabs(loc.file) or raw.startswith(root) or raw.startswith(repo_path):
        try:
            rel = os.path.relpath(loc.file, repo_path).replace(os.sep, "/")
        except ValueError:
            rel = raw
        if not rel.startswith(".."):
            loc.file = rel
            return True
        return False
    # a leading "/" that is not an absolute filesystem path (e.g. checkov's
    # repo_file_path="/main.tf") is repo-relative
    if raw.startswith("/") and not os.path.exists(loc.file):
        loc.file = raw.lstrip("/")
        return True
    loc.file = raw
    return True


def _now() -> str:
    import datetime as dt

    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")
