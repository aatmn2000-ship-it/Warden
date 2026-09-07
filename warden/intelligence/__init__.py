"""Intelligence layer (v0.1 deterministic subset).

The architecture reserves this package for the later AI correlation/triage
layer. For v0.1 it contains only *deterministic* processing that is auditable
and reproducible:

* :mod:`enrich` - enrich a normalized finding with source context/snippets.
* :mod:`dedup`  - collapse correlated, cross-engine findings into one.

AI reasoning deliberately lives *after* these deterministic stages and never
replaces them as the source of truth.
"""

from .dedup import DedupEngine
from .enrich import enrich_snippets

__all__ = ["DedupEngine", "enrich_snippets"]
