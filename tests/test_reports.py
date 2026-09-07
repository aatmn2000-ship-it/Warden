"""Report writers produce valid, useful artifacts."""

import json
import unittest

from warden.models import (
    Category,
    EngineRun,
    Finding,
    Location,
    ScanResult,
    Severity,
)
from warden.reports import get_reporter


def build_scan():
    fs = [
        Finding(
            engine="gitleaks",
            rule_id="aws-access-token",
            title="AWS key",
            message="AWS access key found.",
            severity=Severity.HIGH,
            category=Category.SECRETS,
            location=Location(
                file="app.py", start_line=7, end_line=7, snippet="aws = 'AKIA...'"
            ),
            remediation="Rotate the key.",
            confidence=None,
        ),
        Finding(
            engine="osv",
            rule_id="GHSA-x",
            title="requests vuln",
            message="requests is vulnerable.",
            severity=Severity.CRITICAL,
            category=Category.DEPENDENCY,
            location=Location(file="requirements.txt"),
            metadata={"aliases": ["CVE-2018-1"]},
        ),
    ]
    engines = [
        EngineRun(
            engine="gitleaks", display_name="Gitleaks", status="ran", findings_count=1
        ),
        EngineRun(
            engine="builtin", display_name="Builtin", status="ran", findings_count=1
        ),
    ]
    scan = ScanResult(
        repository={"source": "owner/repo", "head_commit": "a" * 40, "path": "/x"},
        started_at="2026-01-01T00:00:00Z",
        ended_at="2026-01-01T00:00:01Z",
        duration_ms=500,
        config={},
        engines=engines,
        findings=fs,
        deduplicated=fs,
    )
    scan.compute_summary()
    return scan


class JsonReporterTest(unittest.TestCase):
    def test_roundtrip(self):
        body = get_reporter("json")().format(build_scan())
        data = json.loads(body)
        self.assertEqual(data["summary"]["after_dedup"], 2)
        self.assertEqual(len(data["findings"]), 2)


class MarkdownReporterTest(unittest.TestCase):
    def test_headings_and_findings(self):
        body = get_reporter("markdown")().format(build_scan())
        self.assertIn("# 🔍 Warden scan report", body)
        self.assertIn("## Findings", body)
        self.assertIn("app.py:7", body)
        self.assertIn("Rotate the key.", body)


class SarifReporterTest(unittest.TestCase):
    def test_structure(self):
        body = get_reporter("sarif")().format(build_scan())
        data = json.loads(body)
        self.assertEqual(data["version"], "2.1.0")
        run = data["runs"][0]
        self.assertEqual(run["tool"]["driver"]["name"], "Warden")
        self.assertEqual(len(run["results"]), 2)
        for r in run["results"]:
            self.assertIn("ruleId", r)
            self.assertIn("message", r)
            self.assertIn("partialFingerprints", r)
            # GitHub-friendly relative uri (no leading slash)
            uri = r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
            self.assertFalse(uri.startswith("/"), uri)
        # at least one high-severity result maps to error level
        levels = {r["level"] for r in run["results"]}
        self.assertIn("error", levels)

    def test_rule_has_security_severity(self):
        data = json.loads(get_reporter("sarif")().format(build_scan()))
        rules = data["runs"][0]["tool"]["driver"]["rules"]
        props = [r["properties"] for r in rules]
        self.assertTrue(any("security-severity" in p for p in props))


class HtmlReporterTest(unittest.TestCase):
    def test_renders(self):
        body = get_reporter("html")().format(build_scan())
        self.assertIn("<html", body)
        self.assertIn("Findings", body)
        self.assertIn("critical", body)


if __name__ == "__main__":
    unittest.main()
