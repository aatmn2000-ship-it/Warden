"""Configuration for a Warden scan.

Configuration is deliberately simple and declarative so it is easy to persist,
pass through the CLI and reproduce a scan. It is the single source of truth for
which engines run, how hard (severity threshold) to filter and how to behave.

A config may be loaded from a ``warden.toml``/``warden.json`` file, built in
code, or assembled from CLI flags. No third-party dependencies are required, so
the base formats are JSON and a small, dependency-free subset of TOML-like text.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field

from .models import Severity, severity_from

DEFAULT_CONFIG_FILENAMES = ("warden.json", "warden.toml", ".warden.toml")


@dataclass
class EngineSettings:
    """Per-engine runtime settings."""

    enabled: bool = True
    # Path to the binary. If None, the engine is located on $PATH.
    binary: str | None = None
    # Prefer running through a container runtime (docker/podman) when the
    # local binary is missing. Requires the runtime to be installed.
    containerize: bool = False
    image: str | None = None  # engine container image override
    extra_args: list[str] = field(default_factory=list)

    @classmethod
    def from_dict(cls, d: dict) -> EngineSettings:
        return cls(
            enabled=bool(d.get("enabled", True)),
            binary=d.get("binary"),
            containerize=bool(d.get("containerize", False)),
            image=d.get("image"),
            extra_args=list(d.get("extra_args", [])),
        )

    def to_dict(self) -> dict:
        return {
            "enabled": self.enabled,
            "binary": self.binary,
            "containerize": self.containerize,
            "image": self.image,
            "extra_args": self.extra_args,
        }


@dataclass
class WardenConfig:
    """Top-level scan configuration."""

    engines: dict[str, EngineSettings] = field(default_factory=dict)
    # Findings at or below this severity are dropped from reports.
    min_severity: Severity = Severity.INFO
    # Context lines kept around a finding snippet when reading source.
    context_lines: int = 2
    # Only consider findings under these path prefixes ("" = whole repo).
    include_paths: list[str] = field(default_factory=list)
    # Skip findings under these path prefixes (e.g. node_modules, vendor).
    exclude_paths: list[str] = field(default_factory=list)
    # Override a normalized severity for a specific (engine, rule_id).
    # key is "<engine>:<rule_id>", value is a severity name.
    severity_overrides: dict[str, str] = field(default_factory=dict)
    # Timeout (seconds) per engine invocation.
    engine_timeout: int = 600
    # Run built-in heuristic checks even when no external engine is installed.
    builtin_heuristics: bool = True

    @property
    def enabled_engine_names(self) -> list[str]:
        return [name for name, s in self.engines.items() if s.enabled]

    def severity_for(self, finding) -> Severity:
        key = f"{finding.engine}:{finding.rule_id}"
        override = self.severity_overrides.get(key)
        if override:
            return severity_from(override, finding.severity)
        return finding.severity

    def should_include(self, path: str) -> bool:
        p = path.replace(os.sep, "/")
        if self.exclude_paths:
            for ex in self.exclude_paths:
                if p.startswith(ex.rstrip("/") + "/") or p == ex.rstrip("/"):
                    return False
        if self.include_paths:
            for inc in self.include_paths:
                if p.startswith(inc.rstrip("/") + "/") or p == inc.rstrip("/"):
                    return True
            return False
        return True

    def to_dict(self) -> dict:
        return {
            "engines": {k: v.to_dict() for k, v in self.engines.items()},
            "min_severity": self.min_severity.value,
            "context_lines": self.context_lines,
            "include_paths": self.include_paths,
            "exclude_paths": self.exclude_paths,
            "severity_overrides": self.severity_overrides,
            "engine_timeout": self.engine_timeout,
            "builtin_heuristics": self.builtin_heuristics,
        }

    def apply_overrides(self, findings: list) -> list:
        """Apply configured severity overrides to a list of findings."""
        out = []
        for f in findings:
            f.severity = self.severity_for(f)
            out.append(f)
        return out

    def filter_by_min_severity(self, findings: list) -> list:
        return [f for f in findings if f.severity.rank >= self.min_severity.rank]

    # ------------------------------------------------------------------ io --
    @classmethod
    def load(cls, path: str) -> WardenConfig:
        text = open(path, encoding="utf-8").read()
        if path.endswith(".json"):
            data = json.loads(text)
            return cls.from_dict(data)
        data = _parse_tomlish(text)
        return cls.from_dict(data)

    @classmethod
    def from_dict(cls, data: dict) -> WardenConfig:
        engines = {
            name: EngineSettings.from_dict(settings)
            for name, settings in (data.get("engines") or {}).items()
        }
        cfg = cls(engines=engines)
        if data.get("min_severity"):
            cfg.min_severity = severity_from(data["min_severity"])
        cfg.context_lines = int(data.get("context_lines", cfg.context_lines))
        cfg.include_paths = list(data.get("include_paths", []))
        cfg.exclude_paths = list(data.get("exclude_paths", []))
        cfg.severity_overrides = dict(data.get("severity_overrides", {}))
        cfg.engine_timeout = int(data.get("engine_timeout", cfg.engine_timeout))
        cfg.builtin_heuristics = bool(
            data.get("builtin_heuristics", cfg.builtin_heuristics)
        )
        return cfg

    @classmethod
    def discover_in(cls, path: str) -> WardenConfig | None:
        """Load a config file found in ``path`` if one exists, else None."""
        for name in DEFAULT_CONFIG_FILENAMES:
            candidate = os.path.join(path, name)
            if os.path.isfile(candidate):
                return cls.load(candidate)
        return None


def default_config() -> WardenConfig:
    """Return the default configuration with all known engines enabled.

    Engines remain inert unless their runtime is actually available on the
    machine (see ``available()`` in each adapter) or a binary path is given.
    """
    from . import engines as _engines  # avoid import cycle at module load

    cfg = WardenConfig()
    for engine_cls in _engines.registry():
        cfg.engines[engine_cls.name] = EngineSettings(enabled=True)
    return cfg


# ------------------------------------------------------------- TOML-ish ----
def _parse_tomlish(text: str) -> dict:
    """A tiny, dependency-free parser for the config subset we use.

    Supports the constructs Warden config files need:

        min_severity = "high"
        engine_timeout = 600
        builtin_heuristics = true

        [engines.semgrep]
        enabled = true
        containerize = true

        [severity_overrides]
        "gitleaks:GITLEAKS:generic-api-key" = "high"

    It intentionally does not attempt full TOML support (no tables of tables,
    no arrays of tables) - JSON is the canonical machine format.
    """
    import ast
    import re

    root: dict = {}
    current_table = root
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("[") and line.endswith("]"):
            table = line[1:-1].strip()
            # descend path: [engines.semgrep]
            node = root
            for part in table.split("."):
                node = node.setdefault(part, {})
            current_table = node
            continue
        if "=" not in line:
            continue
        key, _, raw_val = line.partition("=")
        key = key.strip()
        if key.startswith(('"', "'")) and key.endswith(('"', "'")):
            key = ast.literal_eval(key)
        raw_val = raw_val.strip()
        if re.match(r"^\d+$", raw_val):
            parsed: object = int(raw_val)
        elif raw_val.lower() in ("true", "false"):
            parsed = raw_val.lower() == "true"
        else:
            try:
                parsed = ast.literal_eval(raw_val)
            except (ValueError, SyntaxError):
                parsed = raw_val.strip('"').strip("'")
        current_table[key] = parsed
    return root
