# warden:file-ignore — test fixtures intentionally contain vulnerable patterns.
import json

import pytest

from warden.models import Severity
from warden.reporters import json_report, markdown
from warden.scanner import run_scan
from warden.target import normalize_git_target


@pytest.mark.parametrize("given,expected", [
    ("acme/widgets", "https://github.com/acme/widgets.git"),
    ("https://github.com/acme/widgets", "https://github.com/acme/widgets.git"),
    ("https://github.com/acme/widgets.git", "https://github.com/acme/widgets.git"),
    ("https://github.com/acme/widgets/tree/main/src", "https://github.com/acme/widgets.git"),
    ("git@github.com:acme/widgets.git", "https://github.com/acme/widgets.git"),
])
def test_github_target_normalization(given, expected):
    assert normalize_git_target(given) == expected


def test_local_path_is_not_remote(tmp_path):
    assert normalize_git_target(str(tmp_path)) is None


def _write_demo_repo(root):
    token = "ghp_" + "C" * 36  # built at runtime so test sources stay clean
    (root / "app.py").write_text(
        f'import os\nAPI_TOKEN = "{token}"\neval(user_input)\n',  # noqa: S307 (intentional fixture)
    )
    (root / "package.json").write_text(
        '{"name": "demo", "dependencies": {"left-pad": "*"}}')
    (root / "README.md").write_text("# demo\n")


def test_end_to_end_local_scan(tmp_path):
    _write_demo_repo(tmp_path)
    result = run_scan(str(tmp_path))
    assert result.files_scanned >= 3
    assert len(result.scanners_run) == 5
    assert result.score < 100
    assert result.meets_threshold(Severity.HIGH)
    checks = {f.check for f in result.findings}
    assert "secrets/github-token" in checks
    assert "patterns/py-eval-exec" in checks
    assert "dependencies/unpinned-dependency" in checks


def test_scan_respects_skip_and_scanners(tmp_path):
    _write_demo_repo(tmp_path)
    result = run_scan(str(tmp_path), scanners=["health"])
    assert result.scanners_run == ["health"]
    assert all(f.scanner == "health" for f in result.findings)
    result2 = run_scan(str(tmp_path), skip=["secrets", "patterns", "dependencies", "hygiene"])
    assert result2.scanners_run == ["health"]


def test_unknown_scanner_rejected(tmp_path):
    with pytest.raises(ValueError, match="unknown scanner"):
        run_scan(str(tmp_path), scanners=["nope"])


def test_missing_target_rejected(tmp_path):
    with pytest.raises((FileNotFoundError, ValueError, RuntimeError)):
        run_scan(str(tmp_path / "does-not-exist"))


def test_reporters_roundtrip(tmp_path):
    _write_demo_repo(tmp_path)
    result = run_scan(str(tmp_path))
    payload = json.loads(json_report.render(result))
    assert payload["target"] == str(tmp_path)
    assert payload["score"] == result.score
    assert len(payload["findings"]) == len(result.findings)
    doc = markdown.render(result)
    assert "# Warden scan" in doc
    assert "## Project health" in doc
