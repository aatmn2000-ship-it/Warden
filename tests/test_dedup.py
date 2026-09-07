"""Deduplication / correlation tests."""

import unittest

from warden.intelligence.dedup import DedupEngine
from warden.models import Category, Finding, Location, Severity


def make(
    engine,
    rule,
    cat=Category.CODE,
    sev=Severity.MEDIUM,
    file="x.py",
    line=1,
    metadata=None,
    message="m",
):
    return Finding(
        engine=engine,
        rule_id=rule,
        title=rule,
        message=message,
        severity=sev,
        category=cat,
        location=Location(file=file, start_line=line, end_line=line),
        metadata=metadata or {},
    )


class DedupTest(unittest.TestCase):
    def test_exact_duplicate_collapses(self):
        a = make("semgrep", "r1", line=5)
        b = make("semgrep", "r1", line=5)
        reps, dups = DedupEngine.deduplicate([a, b])
        self.assertEqual(len(reps), 1)
        self.assertEqual(len(dups), 1)
        self.assertEqual(dups[0].duplicate_of, reps[0].uid)

    def test_distinct_locations_kept(self):
        a = make("semgrep", "r1", line=5)
        b = make("semgrep", "r1", line=99)
        reps, dups = DedupEngine.deduplicate([a, b])
        self.assertEqual(len(reps), 2)
        self.assertEqual(len(dups), 0)

    def test_cross_engine_alias_dedup(self):
        osv = make(
            "osv",
            "GHSA-mq4v-3h2p-3x3w",
            cat=Category.DEPENDENCY,
            metadata={
                "aliases": ["CVE-2018-18074"],
                "package": "requests",
                "ecosystem": "PyPI",
            },
            file="requirements.txt",
        )
        trivy = make(
            "trivy",
            "CVE-2018-18074",
            cat=Category.DEPENDENCY,
            sev=Severity.HIGH,
            metadata={
                "aliases": ["CVE-2018-18074"],
                "package": "requests",
                "ecosystem": "PyPI",
            },
            file="requirements.txt",
        )
        reps, dups = DedupEngine.deduplicate([osv, trivy])
        self.assertEqual(len(reps), 1, "shared CVE must collapse to one")
        self.assertEqual(len(dups), 1)

    def test_same_secret_two_engines_collapses(self):
        g = Finding(
            engine="gitleaks",
            rule_id="aws",
            title="t",
            message="m",
            severity=Severity.HIGH,
            category=Category.SECRETS,
            location=Location(file="a.py", start_line=10),
        )
        t = Finding(
            engine="trivy",
            rule_id="aws-access-key-id",
            title="t",
            message="m",
            severity=Severity.CRITICAL,
            category=Category.SECRETS,
            location=Location(file="a.py", start_line=10),
        )
        reps, dups = DedupEngine.deduplicate([g, t])
        self.assertEqual(len(reps), 1)
        # representative should be the higher severity one
        self.assertEqual(reps[0].engine, "trivy")

    def test_representative_wins_by_severity(self):
        low = make("semgrep", "r1", sev=Severity.LOW, line=5)
        high = make("semgrep", "r1", sev=Severity.HIGH, line=5)
        reps, _ = DedupEngine.deduplicate([low, high])
        self.assertEqual(reps[0].severity, Severity.HIGH)


if __name__ == "__main__":
    unittest.main()
