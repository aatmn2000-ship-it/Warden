# Engines

Warden normalizes several proven, deterministic open-source scanners. Each engine
is wrapped by one small adapter in `warden/engines/` that knows how to run the
tool and parse its native output. **Engines are optional:** a missing binary makes
an engine report itself as `skipped` (visible in every report) rather than fail
the scan or silently pretend to run.

Warden v0.1 executes engines as **local binaries**. The config exposes a
`containerize` flag for forward-compatibility; Docker-based execution is a
planned v0.1.x enhancement. Until then, install the native binary (or point the
config at one) for an engine to run.

## Enabling an engine

* Install the tool so it is on `$PATH`, **or**
* Set `engines.<name>.binary` in the config to its absolute path.

Then run a scan. `python3 -m warden engines` prints availability for all engines.

## Engine reference

| name        | Tool / install                                                 | Category    | Notes |
|-------------|----------------------------------------------------------------|-------------|-------|
| `gitleaks`  | https://github.com/gitleaks/gitleaks (`brew install gitleaks`) | secrets     | Scans git history + working tree. We run `gitleaks detect`, read its JSON report, redact the secret value. |
| `semgrep`   | https://semgrep.dev (`pip install semgrep`)                    | code        | We run `semgrep scan --json` with a default `--config auto`. For offline/private rule sets, override via `engines.semgrep.extra_args` (e.g. `["--config", "path/to/rules"]`). |
| `osv`       | https://google.github.io/osv-scanner (single Go binary)        | dependency  | `osv-scanner --json <path>`; maps aliases so CVEs/GHSAs unify. |
| `trivy`     | https://aquasecurity.github.io/trivy (`brew install trivy`)    | dependency / container / iaac | `trivy fs --format json --scanners vuln,secret,misconfig`. Vuln detection needs the Trivy DB (network) on first run. |
| `checkov`   | https://www.checkov.io (`pip install checkov`)                 | iaac        | Terraform/K8s/Dockerfile/config. We always pass `--soft-fail` so a findings-report is not mistaken for a crash. |
| `zizmor`    | https://github.com/woodruffw/zizmor (`pipx install zizmor`)    | actions     | GitHub Actions audit. We run `zizmor --format=json <path>` and convert 0-based rows to 1-based. |
| `builtin`   | *(none)*                                                       | heuristic   | Pure-stdlib regex heuristics (always available, low noise). |

### Example: install everything and point gitleaks at a custom binary

```toml
[engines.gitleaks]
binary = "/opt/tools/gitleaks"

[engines.semgrep]
extra_args = ["--config", "p/security-audit"]
```

## Deterministic source of truth

These engines (including `builtin`) are the detection layer. Warden only
normalizes, deduplicates and reports what they find. It never invents findings,
and the planned AI layer will only *interpret* this evidence later (v0.2) — never
replace it.
