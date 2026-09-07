"""Python API surface for Warden.

Examples::

    import warden

    result = warden.scan("https://github.com/owner/repo")
    print(result.summary.after_dedup)

    from warden.reports import get_reporter
    print(get_reporter("sarif")().format(result))
"""

from __future__ import annotations

from .config import WardenConfig, default_config
from .engines import registry
from .models import (
    Category,
    Confidence,
    Finding,
    Location,
    ScanResult,
    ScanSummary,
    Severity,
)
from .orchestrator import scan

__all__ = [
    "scan",
    "WardenConfig",
    "default_config",
    "registry",
    "Finding",
    "Location",
    "ScanResult",
    "ScanSummary",
    "Severity",
    "Category",
    "Confidence",
]
