# Warden 🛡️

**Universal scanner for any GitHub project.** Point Warden at a repo — any
language, any framework — and get a security + health audit in seconds:
leaked secrets, risky dependencies, dangerous code patterns, committed junk,
and overall project health, all in one report with a 0–100 score.

```bash
# Requires Python 3.9+ (and git, for scanning remote repos)
pip install git+https://github.com/aatmn2000-ship-it/Warden.git

# Scan any GitHub repo by URL, SSH, or shorthand…
warden scan https://github.com/acme/widgets
warden scan git@github.com:acme/widgets.git
warden scan acme/widgets

# …any git URL, or a local directory
warden scan https://gitlab.example.com/team/app.git
warden scan ./my-project
```

[![ci](https://github.com/aatmn2000-ship-it/Warden/actions/workflows/ci.yml/badge.svg)](https://github.com/aatmn2000-ship-it/Warden/actions/workflows/ci.yml)
![python](https://img.shields.io/badge/python-3.9%2B-blue)
![license](https://img.shields.io/badge/license-MIT-green)

> **MVP (v0.1.0):** the scan engine is fully offline (only `git clone` needs
> the network), dependency-light, and honest about what it can see locally.
> A vulnerability-database lookup (OSV) is on the roadmap.

---

## What it checks

| Scanner | What it finds |
|---|---|
| `secrets` | 20+ token/key patterns: AWS, GitHub/GitLab, Slack, Stripe, OpenAI, Anthropic, Google, npm/PyPI, private keys, JWTs, DB connection strings, credentials in URLs, hardcoded passwords. Matches are **always redacted** in reports. |
| `dependencies` | npm, pip, Poetry/PEP 621, Go, Cargo, Bundler, Composer, Maven, Gradle, Dockerfiles, GitHub Actions: unpinned versions, plaintext URLs, risky install hooks, `curl\|sh` pipes, unpinned actions, `pull_request_target`. |
| `patterns` | Risky code in Python/JS+TS/Go/Ruby/PHP/JVM: `eval`, `shell=True`, `os.system`, unsafe pickle/YAML, TLS verify off, weak hashes, `innerHTML`, `document.write`, child processes, debuggers, CORS `*`, `http://` URLs, TODO markers. |
| `hygiene` | Committed `.env` files, private keys, credential files, DB dumps, logs, OS/editor junk, committed `node_modules`/bytecode/build output, binaries, and oversized files (with Git LFS hints). |
| `health` | Missing README/license/`.gitignore`/CI/tests/contributing guide/lockfiles, plus git activity signals (stale repo, tiny history, solo maintainer). |

Every finding carries a severity (`critical` → `info`), a location, an
explanation, and a fix. The **score** starts at 100 and deducts per finding
(critical −25, high −10, medium −4, low −1).

## Example

Warden ships with an intentionally vulnerable fixture —
[`examples/vulnerable-demo`](examples/vulnerable-demo) (fake credentials only).
Scanning it:

```bash
$ warden scan examples/vulnerable-demo
╭──── Warden score ────╮
│        0/100         │
╰─────── v0.1.0 ───────╯
```

finds 30+ issues, from a committed `.env` (critical) and a live-looking DB
URL (high) down to missing lockfiles and TODO markers. See the full
[`examples/sample-report.md`](examples/sample-report.md).

## Usage

```bash
# Pretty terminal report (default)
warden scan acme/widgets

# Machine- and human-readable reports for CI / PR comments
warden scan acme/widgets --format json --output report.json
warden scan acme/widgets --format markdown --output report.md
warden scan acme/widgets --format all --output ./reports/

# Gate a pipeline: exit 1 if high-or-worse findings exist
warden scan acme/widgets --fail-on high

# Run a subset of scanners, or skip some
warden scan acme/widgets --scanners secrets,dependencies
warden scan acme/widgets --skip health

# Exclude paths, tune thresholds, pin a branch
warden scan acme/widgets --exclude 'docs/**' --exclude 'fixtures/**'
warden scan acme/widgets --large-file-mb 10 --max-file-mb 5
warden scan acme/widgets --branch develop --depth 10

# Misc
warden scanners     # list scanners
warden --version
```

**Exit codes:** `0` clean (or below `--fail-on`), `1` findings at/above
`--fail-on`, `2` usage/scan error.

**Target resolution:** `owner/repo` shorthand, GitHub HTTPS/SSH URLs (extra
path segments are tolerated), any other git URL, or a local path. Remote
repos are shallow-cloned to a temp dir and removed afterwards
(`--keep` preserves them).

## Configuration

Repos can ship their own `warden.toml` (CLI flags override it):

```toml
[warden]
exclude = ["docs/**", "fixtures/**"]
skip = []                      # e.g. ["health"]
max_file_mb = 2.0              # skip content scans above this size
large_file_mb = 5.0            # "large file" threshold
fail_on = "never"              # critical|high|medium|low|never
```

See [`warden.example.toml`](warden.example.toml). Validate ideas against the
[demo fixture](examples/vulnerable-demo) first.

### Suppressions

False positive, or a finding you've accepted? Suppress it inline
(any comment style works):

```python
API_KEY = "k9f2m7qxz4tlewp8snr01ac"  # warden:ignore          # whole line
eval(cached_ast)  # warden:ignore=patterns/py-eval-exec        # scoped
```

```python
# warden:file-ignore   # first 5 lines: skip the whole file (e.g. fixtures)
```

Suppressed findings are counted (not silently dropped) in every report.

## Use in CI

```yaml
- run: pip install git+https://github.com/aatmn2000-ship-it/Warden.git
- run: warden scan . --fail-on high
```

This repo [dogfoods itself](.github/workflows/ci.yml): every push runs the
test suite plus a self-scan, and asserts the demo fixture still trips the
planted critical/high findings.

## Project layout

```text
src/warden/
  cli.py            Typer CLI (scan, scanners, version)
  scanner.py        orchestration: discovery, git metadata, suppressions, scoring
  target.py         local path vs GitHub/SSH/shorthand resolution + cloning
  models.py         Finding / ScanResult / Severity
  scanners/         secrets, dependencies, patterns, hygiene, health
  reporters/        terminal (rich), json, markdown
tests/              36 tests, no network required
examples/           vulnerable-demo fixture + sample-report.md
```

## Roadmap

- OSV.dev lookup for known CVEs in pinned dependencies
- SARIF output for GitHub code-scanning integration
- `--watch` mode and pre-commit hook
- AST-aware pattern matching (fewer string-literal false positives)
- HTML report + hosted demo

Contributions welcome — clone the repo, run `pip install -e ".[dev]"` and `pytest -q`.
Please don't commit real secrets (not even to tests — see how the fixtures
build fake tokens at runtime).

## License

MIT — see [LICENSE](LICENSE).
