# warden:file-ignore — test fixtures intentionally contain vulnerable patterns.
from warden.models import Severity
from warden.scanners import secrets

from _helpers import by_check, check_ids, make_ctx

# Built at runtime so test sources contain no literal secret patterns.
FAKE_GITHUB_TOKEN = "ghp_" + "A" * 36
FAKE_AWS_KEY = "AKIA" + "A" * 16
FAKE_STRIPE_KEY = "sk_live_" + "B" * 24
FAKE_PRIVATE_KEY = "-----BEGIN " + "RSA PRIVATE KEY-----"


def test_detects_common_secret_types(tmp_path):
    ctx = make_ctx(tmp_path, {
        "config.py": (
            f'GITHUB_TOKEN = "{FAKE_GITHUB_TOKEN}"\n'
            f'AWS_KEY = "{FAKE_AWS_KEY}"\n'
            f'STRIPE = "{FAKE_STRIPE_KEY}"\n'
            f"{FAKE_PRIVATE_KEY}\n"
        ),
    })
    found = check_ids(secrets.run(ctx))
    assert "secrets/github-token" in found
    assert "secrets/aws-access-key" in found
    assert "secrets/stripe-key" in found
    assert "secrets/private-key" in found


def test_severities_are_sensible(tmp_path):
    ctx = make_ctx(tmp_path, {"a.txt": f"token={FAKE_GITHUB_TOKEN}\nkey={FAKE_AWS_KEY}\n"})
    findings = {f.check: f for f in secrets.run(ctx)}
    assert findings["secrets/github-token"].severity is Severity.CRITICAL
    assert findings["secrets/aws-access-key"].severity is Severity.HIGH


def test_snippets_are_redacted(tmp_path):
    ctx = make_ctx(tmp_path, {"a.txt": f"token={FAKE_GITHUB_TOKEN}\n"})
    findings = by_check(secrets.run(ctx), "secrets/github-token")
    assert findings, "expected a github-token finding"
    assert "***REDACTED***" in findings[0].snippet
    assert FAKE_GITHUB_TOKEN not in findings[0].snippet


def test_placeholders_are_ignored(tmp_path):
    ctx = make_ctx(tmp_path, {"a.txt": (
        'password = "changeme"\n'
        'api_key = "YOUR_API_KEY_HERE"\n'
        'token = "example-token-123"\n'
    )})
    assert secrets.run(ctx) == []


def test_connection_string_detected(tmp_path):
    scheme = "postgres" + "://admin:s3cr3t@db.internal:5432/app"
    ctx = make_ctx(tmp_path, {
        ".env": f"DATABASE_URL={scheme}\n",
    })
    found = check_ids(secrets.run(ctx))
    assert "secrets/connection-string" in found
