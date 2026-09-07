"""Small shared helpers: subprocess running, binary discovery, file walks."""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

# Paths never worth scanning regardless of repository type.
ALWAYS_IGNORE_DIRS = {
    ".git",
    ".hg",
    ".svn",
    "node_modules",
    "vendor",
    "__pycache__",
    ".mypy_cache",
    ".pytest_cache",
    ".tox",
    ".venv",
    "venv",
    "env",
    "dist",
    "build",
    "target",
    ".next",
    ".nuxt",
    ".cache",
    ".idea",
    ".vscode",
    "coverage",
    ".gradle",
}
# Text file extensions that may hold secrets/code of interest.
TEXT_EXTENSIONS = {
    ".py",
    ".js",
    ".ts",
    ".jsx",
    ".tsx",
    ".rb",
    ".go",
    ".rs",
    ".java",
    ".kt",
    ".cs",
    ".php",
    ".c",
    ".cpp",
    ".h",
    ".hpp",
    ".swift",
    ".sh",
    ".bash",
    ".zsh",
    ".ps1",
    ".sql",
    ".yml",
    ".yaml",
    ".toml",
    ".json",
    ".env",
    ".ini",
    ".cfg",
    ".conf",
    ".xml",
    ".html",
    ".md",
    ".txt",
    ".gradle",
    ".properties",
    ".tf",
    ".tfvars",
    ".csproj",
    ".sln",
    ".lock",
    ".mod",
    ".sum",
    "Dockerfile",
    ".dockerfile",
    ".dockerignore",
    ".gitignore",
    ".gitattributes",
}


class ToolError(Exception):
    """Raised when an engine subprocess fails in an unexpected way."""


def run_command(
    cmd: list[str], cwd: str, timeout: int = 600, env_extra: dict | None = None
) -> subprocess.CompletedProcess:
    """Run a command, raising :class:`ToolError` on non-zero exit or timeout."""
    env = dict(os.environ)
    if env_extra:
        env.update(env_extra)
    try:
        proc = subprocess.run(
            cmd,
            cwd=cwd,
            capture_output=True,
            text=True,
            timeout=timeout,
            env=env,
        )
    except FileNotFoundError as e:
        raise ToolError(f"Executable not found: {cmd[0]}") from e
    except subprocess.TimeoutExpired as e:
        raise ToolError(f"Command timed out after {timeout}s: {' '.join(cmd)}") from e
    return proc


def find_binary(name: str, explicit: str | None = None) -> str | None:
    """Locate an executable. Returns absolute path or None."""
    if explicit:
        if os.path.isfile(explicit) and os.access(explicit, os.X_OK):
            return explicit
        found = shutil.which(explicit)
        if found:
            return found
        return None
    found = shutil.which(name)
    return found


def find_container_runtime() -> str | None:
    for name in ("docker", "podman"):
        if shutil.which(name):
            return name
    return None


def iter_source_files(
    root: str, exclude_dirs: list[str] | None = None, limit_ext: bool = False
) -> list[str]:
    """Return repo-relative file paths worth scanning (sorted, deterministic).

    Uses ``git ls-files`` when available so ignored/untracked build junk is
    skipped; otherwise falls back to a directory walk honouring
    :data:`ALWAYS_IGNORE_DIRS`.
    """
    git_dir = os.path.join(root, ".git")
    if os.path.isdir(git_dir):
        try:
            proc = subprocess.run(
                ["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
                cwd=root,
                capture_output=True,
                text=True,
                timeout=120,
            )
            if proc.returncode == 0:
                tracked = [n for n in proc.stdout.split("\0") if n]
                tracked = [n for n in tracked if os.path.isfile(os.path.join(root, n))]
                return _filter_names(root, tracked, exclude_dirs, limit_ext)
        except Exception:
            pass  # fall through to walk
    # fallback walk
    names: list[str] = []
    for base, dirs, files in os.walk(root):
        rel = os.path.relpath(base, root)
        dirs[:] = [
            d for d in dirs if d not in ALWAYS_IGNORE_DIRS and not d.startswith(".")
        ]
        for f in files:
            names.append(os.path.normpath(os.path.join(rel, f)))
    return _filter_names(root, names, exclude_dirs, limit_ext)


def _filter_names(
    root: str, names: list[str], exclude_dirs: list[str] | None, limit_ext: bool
) -> list[str]:
    exclude = set(exclude_dirs or [])
    out: list[str] = []
    for n in names:
        norm = n.replace(os.sep, "/")
        if norm == ".git" or norm.startswith(".git/"):
            continue
        parts = norm.split("/")
        if any(p in ALWAYS_IGNORE_DIRS for p in parts):
            continue
        if any(p in exclude for p in parts):
            continue
        if limit_ext:
            if (
                Path(norm).suffix.lower() not in TEXT_EXTENSIONS
                and basename_check(norm) is False
            ):
                continue
        out.append(norm)
    return sorted(out)


def basename_check(name: str):
    base = name.rsplit("/", 1)[-1]
    if base.upper() in (
        "DOCKERFILE",
        "MAKEFILE",
        "GEMFILE",
        "GO.MOD",
        "GO.SUM",
        "POETRY.LOCK",
        "PACKAGE-LOCK.JSON",
        "YARN.LOCK",
        "PIPFILE",
        "PIPFILE.LOCK",
    ):
        return True
    return None


def read_lines(path: str, start_line: int, context: int = 2) -> list[str] | None:
    """Return context lines around ``start_line`` (1-based) or None if unreadable."""
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            lines = fh.readlines()
    except (OSError, UnicodeDecodeError):
        return None
    lo = max(0, start_line - 1 - context)
    hi = min(len(lines), start_line - 1 + context + 1)
    return [ln.rstrip("\n") for ln in lines[lo:hi]]
