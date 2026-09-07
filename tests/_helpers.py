"""Shared test helpers for building in-memory scan contexts."""
from __future__ import annotations

from pathlib import Path

from warden.models import ScanContext


def make_ctx(root: Path, files: dict[str, str], tracked=None, **config) -> ScanContext:
    for rel, content in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content)
    rels = sorted(files)
    dirs = set()
    for rel in rels:
        parent = str(Path(rel).parent)
        if parent != ".":
            dirs.add(parent + "/")
    if tracked is None:
        tracked = set(rels)
    return ScanContext(
        root=root, text_files=rels, all_files=rels, dirs=dirs,
        tracked=set(tracked), config={"cloned": False, **config},
    )


def check_ids(findings) -> set[str]:
    return {f.check for f in findings}


def by_check(findings, check: str):
    return [f for f in findings if f.check == check]
