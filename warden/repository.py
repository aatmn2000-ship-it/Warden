"""Repository acquisition.

Accepts either a GitHub URL (https or git+ssh), an ``owner/repo`` shorthand, or
an existing local directory, and produces a local checkout that the scan
engines can run against.
"""

from __future__ import annotations

import datetime as _dt
import os
import re
import shutil
import subprocess
import tempfile
from dataclasses import dataclass, field

GITHUB_SSH_RE = re.compile(r"^git@github\.com[:/]([^/]+)/([^/]+?)(?:\.git)?$")
GITHUB_HTTPS_RE = re.compile(
    r"^(?:https?://)?(?:www\.)?github\.com[:/]([^/]+)/([^/]+?)(?:\.git)?/?$"
)
OWNER_REPO_RE = re.compile(r"^[\w.\-]+/[\w.\-]+$")


class RepositoryError(Exception):
    pass


@dataclass
class Repository:
    """A local repository checkout plus provenance metadata."""

    path: str
    source: str  # the original target passed by the user
    is_remote: bool
    remote_url: str | None = None
    head_commit: str | None = None
    head_branch: str | None = None
    default_branch: str | None = None
    clone_ref: str | None = None
    cloned_to_temp: bool = False
    _tmpdir: str | None = field(default=None, repr=False)

    @classmethod
    def from_target(
        cls,
        target: str,
        workdir: str | None = None,
        fetch: bool = True,
        ref: str | None = None,
        depth: int = 1,
    ) -> Repository:
        """Build a :class:`Repository` from a URL or a local path.

        ``target`` may be:
          * ``https://github.com/owner/repo``
          * ``git@github.com:owner/repo.git``
          * ``owner/repo``  (GitHub shorthand)
          * an existing absolute/relative local directory
        """
        if _looks_remote(target):
            return cls._clone(target, workdir=workdir, ref=ref, depth=depth)
        path = os.path.abspath(os.path.expanduser(target))
        if not os.path.isdir(path):
            raise RepositoryError(
                f"Target is neither a recognized GitHub reference nor an "
                f"existing directory: {target!r}"
            )
        repo = cls(path=path, source=target, is_remote=False)
        repo._read_git_metadata()
        return repo

    # ------------------------------------------------------------------ clone
    @classmethod
    def _clone(
        cls, target: str, workdir: str | None, ref: str | None, depth: int
    ) -> Repository:
        https = _to_https(target)
        if workdir is None:
            base = tempfile.mkdtemp(prefix="warden-")
        else:
            base = os.path.abspath(os.path.expanduser(workdir))
            os.makedirs(base, exist_ok=True)
        name = _repo_name(https)
        dest = os.path.join(base, name)
        if os.path.exists(dest):
            shutil.rmtree(dest)
        os.makedirs(dest, exist_ok=True)
        args = ["git", "clone"]
        if ref:
            args += ["--branch", ref]
        if depth:
            args += ["--depth", str(depth)]
        args += [https, dest]
        env = dict(os.environ, GIT_TERMINAL_PROMPT="0")
        try:
            _run_git(args, env=env, cwd=base)
        except subprocess.CalledProcessError as e:
            raise RepositoryError(
                f"Could not clone {https!r} (exit {e.returncode}): "
                f"{e.stderr.strip() or e.stdout.strip() or 'unknown error'}"
            ) from e
        repo = cls(
            path=dest,
            source=target,
            is_remote=True,
            remote_url=https,
            clone_ref=ref,
            cloned_to_temp=(workdir is None),
        )
        repo._tmpdir = base if workdir is None else None
        repo._read_git_metadata()
        return repo

    def _read_git_metadata(self) -> None:
        git_dir = os.path.join(self.path, ".git")
        if not os.path.isdir(git_dir):
            return
        try:
            head = subprocess.run(
                ["git", "rev-parse", "HEAD"],
                cwd=self.path,
                capture_output=True,
                text=True,
                timeout=30,
            )
            if head.returncode == 0:
                self.head_commit = head.stdout.strip()
            branch = subprocess.run(
                ["git", "rev-parse", "--abbrev-ref", "HEAD"],
                cwd=self.path,
                capture_output=True,
                text=True,
                timeout=30,
            )
            if branch.returncode == 0:
                self.head_branch = branch.stdout.strip()
        except Exception:
            pass

    @property
    def info(self) -> dict:
        return {
            "path": self.path,
            "source": self.source,
            "is_remote": self.is_remote,
            "remote_url": self.remote_url,
            "head_commit": self.head_commit,
            "head_branch": self.head_branch,
            "clone_ref": self.clone_ref,
        }

    def release(self) -> None:
        """Remove a temporary clone from disk. No-op for local dirs."""
        if self.cloned_to_temp and self._tmpdir and os.path.isdir(self._tmpdir):
            shutil.rmtree(self._tmpdir, ignore_errors=True)
            self._tmpdir = None


def _looks_remote(target: str) -> bool:
    return (
        GITHUB_SSH_RE.match(target) is not None
        or GITHUB_HTTPS_RE.match(target) is not None
        or OWNER_REPO_RE.match(target) is not None
    )


def _to_https(target: str) -> str:
    m = GITHUB_SSH_RE.match(target) or GITHUB_HTTPS_RE.match(target)
    if m:
        return f"https://github.com/{m.group(1)}/{m.group(2)}.git"
    if OWNER_REPO_RE.match(target):
        return f"https://github.com/{target}.git"
    raise RepositoryError(f"Not a recognized remote reference: {target!r}")


def _repo_name(https_url: str) -> str:
    return https_url.rstrip("/").rstrip(".git").rsplit("/", 1)[-1]


def _run_git(args: list[str], env: dict, cwd: str) -> None:
    subprocess.run(
        args,
        check=True,
        cwd=cwd,
        env=env,
        capture_output=True,
        text=True,
        timeout=300,
    )


def utcnow() -> str:
    return _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="seconds")
