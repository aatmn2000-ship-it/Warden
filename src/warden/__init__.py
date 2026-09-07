"""Warden — universal scanner for any GitHub project.

Give Warden a GitHub URL (or a local path) and it audits the project for
leaked secrets, risky dependencies, dangerous code patterns, hygiene
problems and overall repo health.
"""

from ._version import __version__
from .models import Finding, ScanContext, ScanResult, Severity
from .scanner import run_scan

__all__ = ["__version__", "Finding", "ScanContext", "ScanResult", "Severity", "run_scan"]
