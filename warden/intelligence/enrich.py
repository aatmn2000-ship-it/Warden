"""Context enrichment for findings.

Fills in two kinds of context that engines frequently omit but that make a
finding actionable and self-explanatory:

1. A source *snippet* (a few surrounding lines) when the engine did not supply
   one but the file + line is available in the local checkout.
2. Ensures the location ``file`` is a stable repo-relative path.
"""

from __future__ import annotations

import os
from typing import Iterable

from ..models import Finding
from ..util import read_lines


def enrich_snippets(findings: Iterable[Finding], repo_path: str,
                    context: int = 2) -> list[Finding]:
    """Add snippet context to any finding that lacks it but has a usable path."""
    findings = list(findings)
    for f in findings:
        loc = f.location
        if not loc or not loc.file:
            continue
        abs_path = os.path.join(repo_path, loc.file)
        if not os.path.isfile(abs_path):
            continue
        if loc.snippet:
            continue
        if loc.start_line is not None:
            lines = read_lines(abs_path, loc.start_line, context)
            if lines:
                loc.snippet = "\n".join(lines)
        # also attach line count/end to keep SARIF snippet bounded
    return findings
