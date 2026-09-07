"""Built-in Warden scanners.

Every scanner module exposes ``NAME``, ``DESCRIPTION`` and
``run(ctx) -> list[Finding]``.
"""

from . import dependencies, health, hygiene, patterns, secrets

SCANNERS = {
    secrets.NAME: secrets,
    dependencies.NAME: dependencies,
    patterns.NAME: patterns,
    hygiene.NAME: hygiene,
    health.NAME: health,
}

__all__ = ["SCANNERS", "dependencies", "health", "hygiene", "patterns", "secrets"]
