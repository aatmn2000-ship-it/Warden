"""Warden v0.1 - Universal Repository Security Scanner.

A modular repository scanner that accepts a GitHub URL or a local repository,
runs a set of deterministic security/static-analysis engines, normalizes their
findings into one common schema, deduplicates correlated findings, and emits
machine- and human-readable reports (SARIF, JSON, Markdown, HTML).

Design principle (from the architecture blueprint):

    Deterministic scanners -> Evidence -> Normalize -> Deduplicate -> Report

The scanners are the source of truth; nothing here is LLM-driven. An optional
AI correlation / remediation layer belongs to v0.2+ and is intentionally not
part of this first milestone.
"""

from .models import (
    Category,
    Finding,
    Location,
    ScanResult,
    ScanSummary,
    Severity,
)

__version__ = "0.1.0"

__all__ = [
    "Category",
    "Finding",
    "Location",
    "ScanResult",
    "ScanSummary",
    "Severity",
    "__version__",
]
