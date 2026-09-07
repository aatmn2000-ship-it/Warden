"""Resolve scan targets (local paths, GitHub repos, git URLs) to local directories."""
from __future__ import annotations

import re
import shutil
import subprocess
import tempfile
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterator

GITHUB_HTTPS_RE = re.compile(
    r"^(?:https?://)?(?:www\.)?github\.com/"
    r"(?P<owner>[^/\s#?]+)/(?P<repo>[^/\s#?]+?)(?:\.git)?(?:[?#].*)?(?:/.*)?$",
    re.IGNORECASE,
)
GITHUB_SSH_RE = re.compile(
    r"^git@github\.com:(?P<owner>[^/\s]+)/(?P<repo>[^/\s]+?)(?:\.git)?$",
    re.IGNORECASE,
)
SHORTHAND_RE = re.compile(r"^(?P<owner>[\w.\-]+)/(?P<repo>[\w.\-]+)$")
GENERIC_GIT_URL_RE = re.compile(r"^(https?://|ssh://|git@).+$", re.IGNORECASE)


def normalize_git_target(target: str) -> str | None:
    """Return a cloneable git URL for ``target``, or ``None`` if it's local.

    Accepts ``owner/repo`` shorthand, GitHub HTTPS/SSH URLs (extra path
    segments like ``/tree/main/...`` are tolerated) and any other git URL.
    An existing local path always wins over shorthand interpretation.
    """
    text = target.strip()
    if Path(text).expanduser().exists():
        return None
    match = GITHUB_HTTPS_RE.match(text) or GITHUB_SSH_RE.match(text)
    if match:
        return f"https://github.com/{match.group('owner')}/{match.group('repo')}.git"
    short = SHORTHAND_RE.match(text)
    if short:
        return f"https://github.com/{short.group('owner')}/{short.group('repo')}.git"
    if GENERIC_GIT_URL_RE.match(text):
        return text
    return None


@dataclass
class ResolvedTarget:
    display: str
    local_path: Path
    repo_url: str | None
    cloned: bool
    commit: str | None = None
    branch: str | None = None


@contextmanager
def resolve_target(
    target: str,
    branch: str | None = None,
    depth: int = 50,
    keep: bool = False,
) -> Iterator[ResolvedTarget]:
    """Resolve ``target`` to a local directory, cloning remote repos to temp.

    Yields a :class:`ResolvedTarget`. Cloned checkouts are removed on exit
    unless ``keep`` is set.
    """
    url = normalize_git_target(target)
    if url is None:
        path = Path(target).expanduser().resolve()
        if not path.exists():
            raise FileNotFoundError(f"target does not exist: {target}")
        if not path.is_dir():
            raise ValueError(f"target is not a directory: {target}")
        yield ResolvedTarget(display=target, local_path=path, repo_url=None, cloned=False)
        return

    tmp = Path(tempfile.mkdtemp(prefix="warden-"))
    dest = tmp / "repo"
    cmd = ["git", "clone", "--quiet"]
    if depth and depth > 0:
        cmd += ["--depth", str(depth)]
    if branch:
        cmd += ["--branch", branch]
    cmd += [url, str(dest)]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
    except FileNotFoundError:
        shutil.rmtree(tmp, ignore_errors=True)
        raise RuntimeError("git is required to scan remote repositories but was not found")
    except subprocess.TimeoutExpired:
        shutil.rmtree(tmp, ignore_errors=True)
        raise RuntimeError(f"git clone timed out for {target}")
    if proc.returncode != 0:
        shutil.rmtree(tmp, ignore_errors=True)
        detail = (proc.stderr or proc.stdout or "").strip().splitlines()
        hint = detail[-1] if detail else "unknown git error"
        raise RuntimeError(f"could not clone {target}: {hint}")
    try:
        meta = get_git_metadata(dest)
        yield ResolvedTarget(
            display=target,
            local_path=dest,
            repo_url=url,
            cloned=True,
            commit=meta.get("commit") or None,
            branch=meta.get("branch") or None,
        )
    finally:
        if not keep:
            shutil.rmtree(tmp, ignore_errors=True)


def _git(root: Path, *args: str, timeout: int = 30) -> str:
    try:
        proc = subprocess.run(
            ["git", "-C", str(root), *args],
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    except (OSError, subprocess.SubprocessError):
        return ""
    if proc.returncode != 0:
        return ""
    return proc.stdout.strip()


def get_git_metadata(root: Path) -> dict[str, Any]:
    """Best-effort git metadata for a checkout (empty dict when unavailable)."""
    if not _git(root, "rev-parse", "--git-dir"):
        return {}
    meta: dict[str, Any] = {}
    meta["commit"] = _git(root, "rev-parse", "HEAD") or None
    branch = _git(root, "rev-parse", "--abbrev-ref", "HEAD")
    meta["branch"] = branch if branch and branch != "HEAD" else None
    meta["remote"] = _git(root, "remote", "get-url", "origin") or None
    count = _git(root, "rev-list", "--count", "HEAD")
    meta["commit_count"] = int(count) if count.isdigit() else None
    last = _git(root, "log", "-1", "--format=%H%x1f%cI%x1f%s", "HEAD")
    if last:
        parts = last.split("\x1f")
        meta["last_commit"] = {
            "hash": parts[0] if len(parts) > 0 else None,
            "date": parts[1] if len(parts) > 1 else None,
            "subject": parts[2] if len(parts) > 2 else None,
        }
    first = _git(root, "log", "-1", "--reverse", "--format=%cI", "HEAD")
    meta["first_commit_date"] = first or None
    contributors: list[dict[str, Any]] = []
    for line in _git(root, "shortlog", "-sne", "HEAD").splitlines()[:20]:
        match = re.match(r"\s*(\d+)\s+(.*)", line)
        if not match:
            continue
        name_email = match.group(2)
        email_match = re.search(r"<([^<>]+)>", name_email)
        contributors.append(
            {
                "commits": int(match.group(1)),
                "name": name_email[: email_match.start()].strip() if email_match else name_email,
                "email": email_match.group(1) if email_match else None,
            }
        )
    meta["contributors"] = contributors
    return meta


def get_tracked_files(root: Path) -> set[str] | None:
    """Return git-tracked relative paths, or ``None`` outside a git repo."""
    if not _git(root, "rev-parse", "--git-dir"):
        return None
    try:
        proc = subprocess.run(
            ["git", "-C", str(root), "ls-files", "-z"],
            capture_output=True,
            text=True,
            timeout=60,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if proc.returncode != 0:
        return None
    return {entry for entry in proc.stdout.split("\x00") if entry}
