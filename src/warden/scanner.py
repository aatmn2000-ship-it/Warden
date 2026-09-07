"""Orchestrate file discovery and scanner execution."""
from __future__ import annotations

import fnmatch
import os
import re
import time
from os.path import splitext
from pathlib import Path
from typing import Any

from ._version import __version__
from .models import SCORE_PENALTY, SEVERITY_ORDER, Finding, ScanContext, ScanResult
from .scanners import SCANNERS
from .target import get_git_metadata, get_tracked_files, resolve_target

# Directories never descended into for content scans (still noted as present).
SKIP_DIRS = {
    ".git", ".hg", ".svn",
    "node_modules", ".venv", "venv", "env", ".tox",
    "__pycache__", ".mypy_cache", ".pytest_cache", ".ruff_cache",
    "dist", "build", ".next", ".nuxt", ".output", "out",
    "target", "vendor", ".bundle", ".gradle",
    ".idea", ".vscode", "coverage", ".nyc_output",
}

# Files excluded from *content* scans (still visible to hygiene/health).
SKIP_CONTENT_GLOBS = {
    "*.min.js", "*.min.css", "*.map",
    "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "bun.lockb",
    "poetry.lock", "Pipfile.lock", "Cargo.lock", "Gemfile.lock", "composer.lock",
}

BINARY_EXTS = {
    ".png", ".jpg", ".jpeg", ".gif", ".bmp", ".ico", ".webp", ".avif",
    ".tif", ".tiff", ".mp3", ".wav", ".ogg", ".flac", ".mp4", ".mov",
    ".avi", ".mkv", ".zip", ".tar", ".gz", ".bz2", ".xz", ".7z", ".rar",
    ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx",
    ".exe", ".dll", ".so", ".dylib", ".o", ".a", ".obj", ".class", ".jar",
    ".war", ".ttf", ".otf", ".woff", ".woff2", ".eot",
    ".psd", ".sketch", ".fig", ".sqlite", ".sqlite3", ".db",
    ".pyc", ".pyo", ".wasm", ".ttc",
}

DEFAULT_CONFIG: dict[str, Any] = {
    "exclude": [],
    "skip": [],
    "max_file_mb": 2.0,
    "large_file_mb": 5.0,
    "fail_on": "never",
}


def load_repo_config(root: Path) -> dict[str, Any]:
    """Load optional ``[warden]`` settings from ``warden.toml`` in the target."""
    from .models import load_toml

    data = load_toml(root / "warden.toml")
    section = data.get("warden", data.get("tool", {}).get("warden", {}))
    if not isinstance(section, dict):
        return {}
    config: dict[str, Any] = {}
    if isinstance(section.get("exclude"), list):
        config["exclude"] = [str(p) for p in section["exclude"]]
    if isinstance(section.get("skip"), list):
        config["skip"] = [str(s) for s in section["skip"]]
    for key in ("max_file_mb", "large_file_mb"):
        try:
            config[key] = float(section[key])
        except (KeyError, TypeError, ValueError):
            pass
    if isinstance(section.get("fail_on"), str):
        config["fail_on"] = section["fail_on"]
    return config


def _is_excluded(rel: str, patterns: list[str]) -> bool:
    for pattern in patterns:
        pattern = pattern.strip()
        if not pattern:
            continue
        if fnmatch.fnmatch(rel, pattern) or fnmatch.fnmatch(f"/{rel}", f"/{pattern}"):
            return True
        # Bare directory names ("dist") exclude everything beneath them.
        if "/" not in pattern.strip("/") and (rel == pattern or rel.startswith(pattern.rstrip("/") + "/")):
            return True
    return False


def discover_files(root: Path, config: dict[str, Any]):
    """Walk ``root`` and split files into content-scannable vs. the rest."""
    max_bytes = int(float(config.get("max_file_mb", 2.0)) * 1024 * 1024)
    excludes = list(config.get("exclude", []))
    text_files: list[str] = []
    all_files: list[str] = []
    dirs: set[str] = set()
    skipped = 0

    for dirpath, dirnames, filenames in os.walk(root):
        # Prune skipped directories (but record that they exist).
        for dirname in list(dirnames):
            full = Path(dirpath) / dirname
            rel = full.relative_to(root).as_posix() + "/"
            dirs.add(rel)
            if dirname in SKIP_DIRS or _is_excluded(rel, excludes):
                dirnames.remove(dirname)
        for filename in filenames:
            full = Path(dirpath) / filename
            if full.is_symlink() or not full.is_file():
                continue
            rel = full.relative_to(root).as_posix()
            parent = str(Path(rel).parent)
            if parent != ".":
                dirs.add(parent + "/")
            all_files.append(rel)
            if _is_excluded(rel, excludes):
                skipped += 1
                continue
            if any(fnmatch.fnmatch(filename, glob) for glob in SKIP_CONTENT_GLOBS):
                continue
            if splitext(filename)[1].lower() in BINARY_EXTS:
                continue
            try:
                if full.stat().st_size > max_bytes:
                    skipped += 1
                    continue
                with open(full, "rb") as fh:
                    if b"\x00" in fh.read(8192):
                        continue
            except OSError:
                skipped += 1
                continue
            text_files.append(rel)

    return sorted(text_files), sorted(all_files), dirs, skipped


def compute_score(findings: list[Finding]) -> int:
    penalty = sum(SCORE_PENALTY[f.severity] for f in findings)
    return max(0, 100 - penalty)


IGNORE_RE = re.compile(r"warden\s*:\s*ignore\b\s*(?:=\s*([^\s#;]+))?", re.IGNORECASE)
FILE_IGNORE_RE = re.compile(r"warden\s*:\s*file-ignore\b", re.IGNORECASE)


def apply_suppressions(root: Path, findings: list[Finding]) -> tuple[list[Finding], int]:
    """Drop findings suppressed by inline ``warden:ignore`` comments.

    - ``# warden:ignore`` (any comment style) on a finding's line drops it.
    - ``# warden:ignore=check-id[,check-id]`` drops only matching checks
      (accepts ``scanner/check``, ``check`` or ``scanner`` names).
    - ``warden:file-ignore`` in the first 5 lines drops the whole file
      (also covers findings without a line number).
    """
    line_cache: dict[str, list[str]] = {}

    def file_lines(rel: str) -> list[str]:
        if rel not in line_cache:
            try:
                text = (root / rel).read_text(encoding="utf-8", errors="replace")
            except OSError:
                text = ""
            line_cache[rel] = text.splitlines()
        return line_cache[rel]

    kept: list[Finding] = []
    suppressed = 0
    for finding in findings:
        if not finding.path:
            kept.append(finding)
            continue
        lines = file_lines(finding.path)
        if any(FILE_IGNORE_RE.search(line) for line in lines[:5]):
            suppressed += 1
            continue
        if finding.line and 1 <= finding.line <= len(lines):
            match = IGNORE_RE.search(lines[finding.line - 1])
            if match:
                scope = (match.group(1) or "").strip()
                if not scope:
                    suppressed += 1
                    continue
                wanted = {part.strip().lower() for part in scope.split(",")}
                candidates = {
                    finding.check.lower(),
                    finding.check_id.lower(),
                    finding.scanner.lower(),
                }
                if wanted & candidates:
                    suppressed += 1
                    continue
        kept.append(finding)
    return kept, suppressed


def run_scan(
    target: str,
    scanners: list[str] | None = None,
    skip: list[str] | None = None,
    exclude: list[str] | None = None,
    max_file_mb: float | None = None,
    large_file_mb: float | None = None,
    branch: str | None = None,
    depth: int = 50,
    keep_clone: bool = False,
) -> ScanResult:
    """Scan ``target`` (GitHub URL, git URL or local path) and return results."""
    started = time.time()
    with resolve_target(target, branch=branch, depth=depth, keep=keep_clone) as resolved:
        root = resolved.local_path
        config = dict(DEFAULT_CONFIG)
        config.update(load_repo_config(root))
        if exclude:
            config["exclude"] = list(config.get("exclude", [])) + list(exclude)
        if max_file_mb is not None:
            config["max_file_mb"] = max_file_mb
        if large_file_mb is not None:
            config["large_file_mb"] = large_file_mb

        skip_set = {s.strip().lower() for s in list(config.get("skip", [])) + list(skip or [])}
        if scanners:
            wanted = [s.strip().lower() for s in scanners]
        else:
            wanted = list(SCANNERS)
        unknown = [s for s in wanted if s not in SCANNERS] + [s for s in skip_set if s not in SCANNERS]
        if unknown:
            raise ValueError(f"unknown scanner(s): {', '.join(sorted(set(unknown)))} "
                             f"(choose from {', '.join(SCANNERS)})")
        selected = [s for s in wanted if s not in skip_set]
        if not selected:
            raise ValueError("no scanners selected (everything was skipped)")

        text_files, all_files, dirs, skipped = discover_files(root, config)
        git_meta = get_git_metadata(root)
        tracked = get_tracked_files(root)

        ctx = ScanContext(
            root=root,
            text_files=text_files,
            all_files=all_files,
            dirs=dirs,
            tracked=tracked,
            git=git_meta,
            config={**config, "cloned": resolved.cloned},
        )

        findings: list[Finding] = []
        errors: list[str] = []
        for name in selected:
            try:
                findings.extend(SCANNERS[name].run(ctx))
            except Exception as exc:  # one bad scanner must not kill the scan
                errors.append(f"{name}: {type(exc).__name__}: {exc}")

        findings, suppressed = apply_suppressions(root, findings)
        duration = time.time() - started
        return ScanResult(
            target=resolved.display,
            source=resolved.repo_url or str(root),
            cloned=resolved.cloned,
            commit=resolved.commit or git_meta.get("commit"),
            branch=resolved.branch or git_meta.get("branch"),
            files_scanned=len(text_files),
            files_skipped=skipped,
            duration_s=duration,
            findings=sorted(
                findings,
                key=lambda f: (f.severity, f.path or "", f.line or 0),
            ),
            scanners_run=selected,
            git=git_meta,
            health=ctx.extras.get("health", []),
            dependencies=ctx.extras.get("dependencies", []),
            errors=errors,
            score=compute_score(findings),
            suppressed=suppressed,
            warden_version=__version__,
        )
