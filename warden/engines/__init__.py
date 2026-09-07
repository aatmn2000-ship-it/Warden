"""Detection engine adapters and their registry.

Each engine maps a real, deterministic open-source scanner to the Warden model.
The registry drives both the config defaults and the orchestrator.
"""

from __future__ import annotations

from ..config import EngineSettings
from .actions import ZizmorEngine
from .base import BaseEngine, EngineResult
from .builtin import BuiltinEngine
from .code import SemgrepEngine
from .containers import TrivyEngine
from .dependencies import OSVEngine
from .iac import CheckovEngine
from .secrets import GitleaksEngine

# Order matters: it is the default execution order and report display order.
_BUILTIN_ENGINES: list[type[BaseEngine]] = [
    GitleaksEngine,     # secrets
    SemgrepEngine,      # source SAST
    OSVEngine,          # dependencies / supply chain
    TrivyEngine,        # dependencies + container + misconfig
    CheckovEngine,      # infrastructure-as-code
    ZizmorEngine,       # GitHub Actions / CI-CD
    BuiltinEngine,      # offline deterministic fallback heuristics
]


def registry() -> list[type[BaseEngine]]:
    """All built-in engine adapter classes, in canonical order."""
    return list(_BUILTIN_ENGINES)


def engine_classes() -> dict[str, type[BaseEngine]]:
    return {cls.name: cls for cls in _BUILTIN_ENGINES}


def instantiate_engines(settings_map: dict[str, EngineSettings] | None = None)\
        -> list[BaseEngine]:
    """Create one adapter per engine, applying any provided per-engine settings."""
    settings_map = settings_map or {}
    out = []
    for cls in _BUILTIN_ENGINES:
        out.append(cls(settings=settings_map.get(cls.name, EngineSettings())))
    return out


__all__ = [
    "BaseEngine",
    "EngineResult",
    "GitleaksEngine",
    "SemgrepEngine",
    "OSVEngine",
    "TrivyEngine",
    "CheckovEngine",
    "ZizmorEngine",
    "BuiltinEngine",
    "registry",
    "engine_classes",
    "instantiate_engines",
]
