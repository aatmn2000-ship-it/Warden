"""Engine output parsers, exercised against realistic engine fixtures."""

import json
import unittest

from warden.engines.actions import ZizmorEngine
from warden.engines.code import SemgrepEngine
from warden.engines.containers import TrivyEngine
from warden.engines.dependencies import OSVEngine
from warden.engines.iac import CheckovEngine
from warden.engines.secrets import GitleaksEngine
from warden.models import Category, Severity


def first(fs):
    return fs[0]


class GitleaksParseTest(unittest.TestCase):
    payload = json.dumps(
        [
            {
                "RuleID": "aws-access-token",
                "Description": "AWS",
                "StartLine": 7,
                "EndLine": 7,
                "StartColumn": 5,
                "EndColumn": 20,
                "Match": "AKIAIOSFODNN7EXAMPLE",
                "Secret": "AKIAIOSFODNN7EXAMPLE",
                "File": "app.py",
                "Commit": "abc123",
                "Entropy": 3.4,
                "Date": "2026-01-01",
            }
        ]
    )

    def test_parse(self):
        fs = GitleaksEngine().parse(self.payload)
        self.assertEqual(len(fs), 1)
        f = fs[0]
        self.assertEqual(f.engine, "gitleaks")
        self.assertEqual(f.category, Category.SECRETS)
        self.assertEqual(f.severity, Severity.HIGH)
        self.assertEqual(f.location.file, "app.py")
        self.assertEqual(f.location.start_line, 7)
        # secret must be redacted, not present in metadata
        self.assertNotIn("AKIAIOSFODNN7EXAMPLE", json.dumps(f.to_dict()))
        self.assertTrue(f.metadata["secret_redacted"])


class SemgrepParseTest(unittest.TestCase):
    payload = json.dumps(
        {
            "results": [
                {
                    "check_id": "python.lang.security.audit.eval-usage.eval-usage",
                    "path": "src/app.py",
                    "start": {"line": 12, "col": 5},
                    "end": {"line": 12, "col": 9},
                    "extra": {
                        "message": "Detected use of eval",
                        "severity": "WARNING",
                        "lines": "x = eval(user)",
                        "metadata": {"cwe": ["CWE-95"]},
                    },
                }
            ],
            "errors": [],
        }
    )

    def test_parse(self):
        fs = SemgrepEngine().parse(self.payload)
        self.assertEqual(len(fs), 1)
        f = fs[0]
        self.assertEqual(f.engine, "semgrep")
        self.assertEqual(f.category, Category.CODE)
        self.assertEqual(f.severity, Severity.MEDIUM)  # WARNING -> medium
        self.assertEqual(f.location.file, "src/app.py")
        self.assertEqual(f.cwe, "CWE-95")


class CheckovParseTest(unittest.TestCase):
    payload = json.dumps(
        [
            {
                "check_type": "terraform",
                "results": {
                    "failed_checks": [
                        {
                            "check_id": "CKV_AWS_20",
                            "check_name": "S3 Bucket has an ACL defined which allows public access",
                            "file": "/repo/infra/main.tf",
                            "repo_file_path": "/infra/main.tf",
                            "file_line_range": [3, 5],
                            "resource": "aws_s3_bucket.example",
                            "check_result": {"result": "FAILED"},
                            "severity": "HIGH",
                            "guideline": "https://example.com/CKV_AWS_20",
                        }
                    ]
                },
            }
        ]
    )

    def test_parse(self):
        fs = CheckovEngine().parse(self.payload)
        self.assertEqual(len(fs), 1)
        f = fs[0]
        self.assertEqual(f.engine, "checkov")
        self.assertEqual(f.category, Category.IAAC)
        self.assertEqual(f.severity, Severity.HIGH)
        self.assertEqual(f.location.file, "infra/main.tf")  # leading / stripped
        self.assertEqual(f.rule_id, "CKV_AWS_20")


class OSVParseTest(unittest.TestCase):
    payload = json.dumps(
        {
            "results": [
                {
                    "source": {"path": "requirements.txt", "type": "lockfile"},
                    "packages": [
                        {
                            "package": {
                                "name": "requests",
                                "version": "2.20.0",
                                "ecosystem": "PyPI",
                            },
                            "vulnerabilities": [
                                {
                                    "id": "GHSA-mq4v-3h2p-3x3w",
                                    "aliases": ["CVE-2018-18074"],
                                    "summary": "requests through 2.19.1 has SSRF",
                                    "severity": [{"type": "CVSS_V3", "score": "8.1"}],
                                    "affected": [
                                        {"ranges": [{"events": [{"fixed": "2.20.0"}]}]}
                                    ],
                                }
                            ],
                        }
                    ],
                }
            ]
        }
    )

    def test_parse(self):
        fs = OSVEngine().parse(self.payload)
        self.assertEqual(len(fs), 1)
        f = fs[0]
        self.assertEqual(f.category, Category.DEPENDENCY)
        self.assertEqual(f.rule_id, "GHSA-mq4v-3h2p-3x3w")
        self.assertIn("CVE-2018-18074", f.metadata["aliases"])
        self.assertEqual(f.severity, Severity.HIGH)  # 8.1
        self.assertIsNotNone(f.cvss)


class TrivyParseTest(unittest.TestCase):
    payload = json.dumps(
        {
            "Results": [
                {
                    "Target": "requirements.txt",
                    "Class": "lang-pkgs",
                    "Type": "pip",
                    "Vulnerabilities": [
                        {
                            "VulnerabilityID": "CVE-2018-18074",
                            "PkgName": "requests",
                            "InstalledVersion": "2.20.0",
                            "FixedVersion": "2.21.0",
                            "Severity": "HIGH",
                            "Title": "requests SSRF",
                            "CVSS": {"nvd": {"V3Score": 8.1}},
                        }
                    ],
                },
                {
                    "Target": "infra/main.tf",
                    "Misconfigurations": [
                        {
                            "ID": "AVD-AWS-0086",
                            "Title": "S3 public access",
                            "Severity": "CRITICAL",
                            "CauseMetadata": {"StartLine": 3, "EndLine": 5},
                            "Message": "bucket is public",
                        }
                    ],
                },
                {
                    "Target": "config.py",
                    "Secrets": [
                        {
                            "RuleID": "aws-access-key-id",
                            "Severity": "CRITICAL",
                            "StartLine": 2,
                            "EndLine": 2,
                            "Match": "AKIA...",
                            "Title": "AWS",
                        }
                    ],
                },
            ]
        }
    )

    def test_parse_all_classes(self):
        fs = TrivyEngine().parse(self.payload)
        self.assertEqual(len(fs), 3)
        cats = {f.category for f in fs}
        self.assertIn(Category.DEPENDENCY, cats)
        self.assertIn(Category.IAAC, cats)
        self.assertIn(Category.SECRETS, cats)
        dep = next(f for f in fs if f.category == Category.DEPENDENCY)
        self.assertEqual(dep.rule_id, "CVE-2018-18074")
        self.assertEqual(dep.metadata["fixed_version"], "2.21.0")


class ZizmorParseTest(unittest.TestCase):
    payload = json.dumps(
        [
            {
                "ident": "template-injection",
                "desc": "code injection via template expansion",
                "url": "https://docs.zizmor.sh/audits/#template-injection",
                "determinations": {"confidence": "High", "severity": "High"},
                "locations": [
                    {
                        "symbolic": {
                            "key": {
                                "Local": {"verbatim_path": "./.github/workflows/ci.yml"}
                            },
                            "kind": "Primary",
                        },
                        "concrete": {
                            "location": {
                                "start_point": {"row": 6, "column": 29},
                                "end_point": {"row": 6, "column": 53},
                            },
                            "feature": 'echo "${{ github.event.issue.title }}"',
                        },
                    }
                ],
                "ignored": False,
                "fixes": [{"title": "replace expression with env var"}],
            }
        ]
    )

    def test_parse(self):
        fs = ZizmorEngine().parse(self.payload)
        self.assertEqual(len(fs), 1)
        f = fs[0]
        self.assertEqual(f.engine, "zizmor")
        self.assertEqual(f.category, Category.ACTIONS)
        self.assertEqual(f.severity, Severity.HIGH)
        # zizmor JSON rows are 0-based -> +1 to 1-based
        self.assertEqual(f.location.start_line, 7)
        self.assertEqual(f.location.file, ".github/workflows/ci.yml")


if __name__ == "__main__":
    unittest.main()
