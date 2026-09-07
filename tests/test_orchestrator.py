"""Integration: scanning a local repo through the full pipeline.

This runs without any external engine installed; it exercises the builtin
heuristic fallback plus normalizer/dedup/reporters.
"""

import tempfile
import unittest
from pathlib import Path

from warden.demo import create_demo_repo
from warden.models import Severity
from warden.orchestrator import scan


class OrchestratorIntegrationTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.repo = create_demo_repo(str(Path(cls.tmp.name) / "demo"))
        cls.result = scan(cls.repo)
        cls.result.compute_summary()

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_engines_reported(self):
        self.assertTrue(any(e.status == "ran" for e in self.result.engines))
        # external engines absent in CI sandbox => skipped, not errored
        self.assertTrue(all(e.status != "error" for e in self.result.engines))

    def test_findings_found(self):
        s = self.result.summary
        self.assertGreater(s.after_dedup, 0, "builtin heuristics should find "
                                             "issues in the demo repo")
        self.assertGreaterEqual(s.total_findings, s.after_dedup)

    def test_high_severity_secret(self):
        secrets = [f for f in self.result.deduplicated
                   if f.category.value == "secrets"]
        self.assertTrue(secrets, "demo contains hard-coded credentials")
        self.assertGreaterEqual(max(f.severity for f in secrets), Severity.HIGH)

    def test_all_findings_have_relative_paths(self):
        for f in self.result.deduplicated:
            self.assertTrue(f.location is None or f.location.file == ""
                            or not f.location.file.startswith("/"),
                            f.location.file if f.location else "none")

    def test_no_secret_payloads_leak(self):
        import json
        for f in self.result.deduplicated:
            txt = json.dumps(f.to_dict())
            self.assertNotIn("AKIAIOSFODNN7EXAMPLE", txt)
            self.assertNotIn("wJalrXUtnFEMI", txt)


if __name__ == "__main__":
    unittest.main()
