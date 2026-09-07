# warden:file-ignore — test fixtures intentionally contain vulnerable patterns.
from warden.models import Severity
from warden.scanners import health, hygiene

from _helpers import by_check, check_ids, make_ctx


def test_committed_env_is_critical(tmp_path):
    ctx = make_ctx(tmp_path, {".env": "SECRET=1\n", "app.py": "x = 1\n"},
                   tracked={".env", "app.py"})
    hits = by_check(hygiene.run(ctx), "hygiene/committed-env-file")
    assert len(hits) == 1
    assert hits[0].severity is Severity.CRITICAL


def test_local_only_env_is_low(tmp_path):
    ctx = make_ctx(tmp_path, {".env": "SECRET=1\n"}, tracked=set())
    found = check_ids(hygiene.run(ctx))
    assert "hygiene/local-env-file" in found
    assert "hygiene/committed-env-file" not in found


def test_private_key_and_junk(tmp_path):
    ctx = make_ctx(tmp_path, {
        "deploy.pem": "key-bytes",
        ".DS_Store": "junk",
        "debug.log": "logs",
        "dump.sql": "data",
    })
    found = check_ids(hygiene.run(ctx))
    assert "hygiene/private-key-file" in found
    assert "hygiene/junk-file-committed" in found
    assert "hygiene/log-file-committed" in found
    assert "hygiene/data-dump-file" in found


def test_large_file_flagged(tmp_path):
    big = tmp_path / "model.bin"
    big.write_bytes(b"\0" * (6 * 1024 * 1024))
    ctx = make_ctx(tmp_path, {"README.md": "hi\n"},
                   tracked={"README.md", "model.bin"})
    ctx.all_files.append("model.bin")
    hits = by_check(hygiene.run(ctx), "hygiene/large-file")
    assert len(hits) == 1
    assert hits[0].severity is Severity.MEDIUM  # tracked by default in helper


def test_empty_repo_flagged(tmp_path):
    ctx = make_ctx(tmp_path, {})
    ctx.text_files, ctx.all_files = [], []
    found = check_ids(hygiene.run(ctx))
    assert "hygiene/empty-repository" in found


def test_health_missing_basics(tmp_path):
    ctx = make_ctx(tmp_path, {"app.py": "x = 1\n"})
    found = check_ids(health.run(ctx))
    assert "health/missing-readme" in found
    assert "health/missing-license" in found
    assert "health/missing-gitignore" in found
    assert "health/missing-ci" in found
    assert ctx.extras["health"], "health checks should be recorded"


def test_health_happy_path(tmp_path):
    ctx = make_ctx(tmp_path, {
        "README.md": "# demo\n",
        "LICENSE": "MIT\n",
        ".gitignore": "*.pyc\n",
        ".github/workflows/ci.yml": "on: push\n",
        "tests/test_app.py": "def test_x(): pass\n",
        "CONTRIBUTING.md": "# contributing\n",
        "package.json": '{"name": "d", "description": "demo"}',
        "package-lock.json": "{}",
    })
    assert health.run(ctx) == []
    assert all(item["passed"] for item in ctx.extras["health"])
