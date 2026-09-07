"""Deterministic deduplication / correlation of findings.

Scanners frequently report the *same* underlying problem several times:

* OSV-Scanner and Trivy both report the same CVE (one aliases it ``GHSA-...``,
  the other ``CVE-...``) from a dependency manifest.
* Two overlapping Semgrep rule packs emit an identical match twice.
* Gitleaks and Trivy both flag the same hard-coded secret at the same line.

Deduplication therefore uses two correlation strategies:

* **Dependency findings** are unioned together whenever they reference a shared
  canonical vulnerability identifier (any of ``CVE-``/``GHSA-``/``GO-``/
  ``RUSTSEC-``/``PYSEC-``/... aliases). This is sound: one CVE is one finding.
* **Everything else** collapses when it is the *same* engine, rule, category
  and exact file+line location (the "same thing reported twice" case).

For each equivalence class the highest-severity finding is kept as the
*representative* and the rest are tagged ``duplicate_of`` it, so no evidence is
ever destroyed and a reporter may still opt to show them.

Correlation that would require judgment (e.g. "this secret + this SQLi form an
attack path") is deliberately *not* performed here - that is the job of the
later AI correlation stage, not deterministic dedup.
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence

from ..models import Category, Finding


class DedupEngine:
    def __init__(self) -> None:
        self._findings: list[Finding] = []
        self._all_deduplicated: list[Finding] = []

    def add(self, findings: Iterable[Finding]) -> None:
        self._findings.extend(findings)

    def run(self) -> list[Finding]:
        representatives = _correlate(self._findings)
        # Anything whose duplicate_of was set is evidence, not a representative.
        self._all_deduplicated = [
            f for f in self._findings if f.duplicate_of is not None
        ]
        representatives.sort(key=lambda f: f.sort_key)
        return representatives

    def duplicates(self) -> list[Finding]:
        return list(self._all_deduplicated)

    @staticmethod
    def deduplicate(findings: Iterable[Finding]) -> tuple[list[Finding], list[Finding]]:
        engine = DedupEngine()
        engine.add(findings)
        reps = engine.run()
        return reps, engine.duplicates()


# ----------------------------------------------------------------------------
def _correlate(findings: Sequence[Finding]) -> list[Finding]:
    if not findings:
        return []
    parent = {id(f): id(f) for f in findings}
    by_sig: dict[frozenset, list[Finding]] = {}
    dep_by_id: dict[str, list[Finding]] = {}

    def root(a):
        while parent[a] != a:
            parent[a] = parent[parent[a]]
            a = parent[a]
        return a

    def union(a, b):
        ra, rb = root(id(a)), root(id(b))
        if ra != rb:
            parent[ra] = rb

    # --- dependencies: union by shared canonical vulnerability id ---------
    for f in findings:
        if f.category == Category.DEPENDENCY:
            for cid in _dependency_ids(f):
                dep_by_id.setdefault(cid, []).append(f)
    for group in dep_by_id.values():
        for other in group[1:]:
            union(group[0], other)

    # --- secrets at the same location: same credential, two engines -------
    # e.g. gitleaks + trivy (or two builtin checks) flagging the same line.
    sec_by_loc: dict[tuple, list[Finding]] = {}
    for f in findings:
        loc = f.location
        if f.category == Category.SECRETS and loc and loc.start_line is not None:
            key = (loc.file, loc.start_line, loc.end_line or loc.start_line)
            sec_by_loc.setdefault(key, []).append(f)
    for group in sec_by_loc.values():
        for other in group[1:]:
            union(group[0], other)

    # --- everything else: group by exact signature ------------------------
    for f in findings:
        sig = _exact_signature(f)
        by_sig.setdefault(sig, []).append(f)
    for group in by_sig.values():
        for other in group[1:]:
            union(group[0], other)

    # gather components
    components: dict[int, list[Finding]] = {}
    for f in findings:
        components.setdefault(root(id(f)), []).append(f)

    reps: list[Finding] = []
    for group in components.values():
        order = {id(g): i for i, g in enumerate(group)}
        group.sort(key=lambda g: (-g.severity.rank, order[id(g)]))
        rep = group[0]
        for other in group[1:]:
            other.duplicate_of = rep.uid
        reps.append(rep)
    return reps


def _exact_signature(f: Finding) -> frozenset:
    loc = f.location
    return frozenset(
        (
            f.engine,
            f.category.value,
            f.rule_id,
            loc.file if loc else "",
            str(loc.start_line if loc and loc.start_line else ""),
            str(loc.end_line if loc and loc.end_line else ""),
        )
    )


def _dependency_ids(f: Finding) -> set[str]:
    ids = set()
    meta = f.metadata or {}
    if f.rule_id:
        ids.add(_canonical_vuln_id(f.rule_id))
    for alias in meta.get("aliases") or []:
        ids.add(_canonical_vuln_id(alias))
    return ids


def _canonical_vuln_id(value: str) -> str:
    """Normalize a vuln id across aliases so CVE/GHSA/OSV/GO/RUSTSEC unify."""
    v = (value or "").strip().upper()
    for prefix in (
        "CVE-",
        "GHSA-",
        "GO-",
        "RUSTSEC-",
        "OSV-",
        "PYSEC-",
        "GMS-",
        "DSA-",
        "DLA-",
        "ALAS",
        "RHSA-",
        "USN-",
        "NSWG-",
    ):
        if v.startswith(prefix):
            return v
    return v


def deduplicate(findings: Iterable[Finding]) -> tuple[list[Finding], list[Finding]]:
    return DedupEngine.deduplicate(findings)
