import unittest

from warden.models import (
    Category,
    Finding,
    Location,
    ScanResult,
    ScanSummary,
    Severity,
    severity_from,
)


class SeverityTest(unittest.TestCase):
    def test_rank_order(self):
        self.assertLess(Severity.INFO, Severity.LOW)
        self.assertLess(Severity.LOW, Severity.MEDIUM)
        self.assertLess(Severity.MEDIUM, Severity.HIGH)
        self.assertLess(Severity.HIGH, Severity.CRITICAL)

    def test_from_strings(self):
        self.assertEqual(severity_from("CRITICAL"), Severity.CRITICAL)
        self.assertEqual(severity_from("error"), Severity.HIGH)
        self.assertEqual(severity_from("warning"), Severity.MEDIUM)
        self.assertEqual(severity_from("High"), Severity.HIGH)
        self.assertEqual(severity_from(None), Severity.MEDIUM)

    def test_prefix_match(self):
        self.assertEqual(severity_from("high severity"), Severity.HIGH)
        self.assertEqual(severity_from("SEV: CRITICAL"), Severity.CRITICAL)


class FindingTest(unittest.TestCase):
    def test_dict_location_coercion(self):
        f = Finding(
            engine="gitleaks",
            rule_id="aws",
            title="t",
            message="m",
            severity="high",
            category="secrets",
            location={"file": "a.py", "start_line": 3},
        )
        self.assertIsInstance(f.location, Location)
        self.assertEqual(f.severity, Severity.HIGH)
        self.assertEqual(f.category, Category.SECRETS)
        self.assertEqual(f.location.display, "a.py:3")

    def test_uid_stable(self):
        f1 = Finding(
            engine="g",
            rule_id="r",
            title="t",
            message="m",
            location=Location(file="x.py", start_line=1),
        )
        f2 = Finding(
            engine="g",
            rule_id="r",
            title="t",
            message="m",
            location=Location(file="x.py", start_line=1),
        )
        self.assertEqual(f1.uid, f2.uid)

    def test_location_range_display(self):
        loc = Location(file="a.py", start_line=4, end_line=6)
        self.assertEqual(loc.display, "a.py:4-6")


class ScanResultTest(unittest.TestCase):
    def test_summary_counts(self):
        fs = [
            Finding(
                engine="g",
                rule_id="a",
                title="t",
                message="m",
                severity=Severity.CRITICAL,
                category=Category.SECRETS,
                location=Location(file="a.py"),
            ),
            Finding(
                engine="s",
                rule_id="b",
                title="t",
                message="m",
                severity=Severity.LOW,
                category=Category.CODE,
                location=Location(file="b.py"),
            ),
        ]
        r = ScanResult(
            repository={},
            started_at="",
            ended_at="",
            duration_ms=0,
            config={},
            findings=fs,
            deduplicated=fs,
        )
        s = r.compute_summary()
        self.assertIsInstance(s, ScanSummary)
        self.assertEqual(s.total_findings, 2)
        self.assertEqual(s.after_dedup, 2)
        self.assertEqual(s.by_severity["critical"], 1)
        self.assertEqual(s.by_category["code"], 1)
        self.assertEqual(s.by_engine["g"], 1)


if __name__ == "__main__":
    unittest.main()
