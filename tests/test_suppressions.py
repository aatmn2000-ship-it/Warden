# warden:file-ignore — test fixtures intentionally contain vulnerable patterns.
"""Tests for `warden:ignore` inline suppressions (applied by the orchestrator)."""

from warden.scanner import run_scan


def test_line_ignore_suppresses_finding(tmp_path):
    (tmp_path / "app.py").write_text(
        "eval(user_input)  # warden:ignore\n"
        "eval(other_input)\n"
    )
    result = run_scan(str(tmp_path), scanners=["patterns"])
    assert [f.line for f in result.findings] == [2]
    assert result.suppressed == 1


def test_scoped_ignore_only_matches_listed_checks(tmp_path):
    (tmp_path / "app.py").write_text(
        # scoped to a different check -> finding survives
        "eval(user_input)  # warden:ignore=patterns/py-os-system\n"
        # scoped to this check -> suppressed
        "import os\nos.system('ls')  # warden:ignore=py-os-system\n"
    )
    result = run_scan(str(tmp_path), scanners=["patterns"])
    checks = [(f.check, f.line) for f in result.findings]
    assert ("patterns/py-eval-exec", 1) in checks
    assert not any(check == "patterns/py-os-system" for check, _ in checks)
    assert result.suppressed == 1


def test_file_ignore_suppresses_whole_file(tmp_path):
    token = "ghp_" + "D" * 36
    (tmp_path / "app.py").write_text(
        "# warden:file-ignore\n"
        f'TOKEN = "{token}"\n'
        "eval(user_input)\n"
    )
    result = run_scan(str(tmp_path), scanners=["secrets", "patterns"])
    assert result.findings == []
    assert result.suppressed == 2
