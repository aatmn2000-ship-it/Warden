# warden:file-ignore — test fixtures intentionally contain vulnerable patterns.
from warden.scanners import patterns

from _helpers import by_check, check_ids, make_ctx


def test_python_risky_patterns(tmp_path):
    ctx = make_ctx(tmp_path, {"app.py": (
        "import os\n"
        "eval(user_input)\n"
        "os.system('ls ' + name)\n"
        "requests.get(url, verify=False)\n"
        "import hashlib; hashlib.md5(data)\n"
    )})
    found = check_ids(patterns.run(ctx))
    assert "patterns/py-eval-exec" in found
    assert "patterns/py-os-system" in found
    assert "patterns/py-requests-no-verify" in found
    assert "patterns/py-weak-hash" in found


def test_js_risky_patterns(tmp_path):
    ctx = make_ctx(tmp_path, {"app.js": (
        "eval(code);\n"
        "el.innerHTML = name;\n"
        "console.log(data);\n"
    )})
    found = check_ids(patterns.run(ctx))
    assert "patterns/js-eval" in found
    assert "patterns/js-innerhtml" in found
    assert "patterns/js-console" in found


def test_clean_code_has_no_findings(tmp_path):
    ctx = make_ctx(tmp_path, {"app.py": "def add(a, b):\n    return a + b\n"})
    assert patterns.run(ctx) == []


def test_benign_http_urls_ignored(tmp_path):
    ctx = make_ctx(tmp_path, {"notes.txt": (
        "see http://localhost:8000/docs\n"
        "schema http://www.w3.org/2001/XMLSchema\n"
        "fetch http://insecure-mirror.example-updates.net/pkg.tar.gz\n"
    )})
    http_hits = by_check(patterns.run(ctx), "patterns/insecure-http-url")
    assert len(http_hits) == 1
    assert "insecure-mirror" in http_hits[0].snippet
