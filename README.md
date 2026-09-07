# Warden v0.1 — Universal Repository Security Scanner

> **Deterministic scanners → evidence → normalize → deduplicate → report.**
> The scanners are the source of truth; nothing in v0.1 is LLM-guessed.

Warden v0.1 is the first milestone of a GitHub-repository security + AI code-review
platform. This milestone is a **modular, universal repository scanner** that:

1. accepts a **GitHub repository URL** (`https`, `git+ssh`, or `owner/repo`) or a
   **local directory**,
2. runs multiple proven, deterministic open-source scanners
   ([gitleaks](#gitleaks), [semgrep](#semgrep), [osv-scanner](#osv-scanner),
   [trivy](#trivy), [checkov](#checkov), [zizmor](#zizmor)) over the code,
3. **normalizes** every engine's findings into **one common schema**
   (`warden/models.py`),
4. **correlates and deduplicates** findings so that, for example, the same CVE
   reported by OSV-Scanner *and* Trivy, or the same hard-coded secret flagged by
   two engines, becomes **one** actionable finding instead of several,
5. emits machine- and human-readable reports — **JSON**, **Markdown**,
   **SARIF 2.1.0** (for GitHub Code Scanning), and a self-contained **HTML**
   dashboard.

The later AI correlation / remediation layer, the healthcare/AI-safety engine,
and the autonomous patch-verification loop from the roadmap are **out of scope
for v0.1** and intentionally kept out of the code path so the deterministic core
stays auditable and reproducible.

---

## Design principle

```
     repository
         │
         ▼
  deterministic engines ──► evidence
         │
         ▼
  normalize to one schema ──► deduplicate / correlate
         │
         ▼
        reports (JSON / Markdown / SARIF / HTML)
```

- **Reproducible & auditable** — given the same repo + config + engine versions,
  the same findings come out. No stochastic reasoning.
- **Secrets are redacted** — real credential values never reach a report; the
  finding says *a credential of type X was found here* and marks it redacted.
- **Engines are optional** — a missing engine is reported as *skipped*, never as
  a silent success or a crash.
- **A pure-stdlib builtin engine** runs everywhere (no installs) as a low-noise
  fallback so the pipeline always yields deterministic evidence.

---

## Quickstart

Warden's core is **pure Python 3.10+ standard library** — no pip install required
to run the CLI.

```bash
# 1) scan a local repo
python3 -m warden scan /path/to/project -o reports -f json,markdown,sarif,html

# 2) scan a GitHub repo (clones it first)
python3 -m warden scan https://github.com/owner/repo -o reports

# 3) 'owner/repo' shorthand
python3 -m warden scan owner/repo --ref main -o reports

# 4) list engines & whether their binaries are installed
python3 -m warden engines

# 5) create a deliberately-vulnerable demo repo to try it end-to-end
python3 -m warden demo-target ./demo-app
python3 -m warden scan ./demo-app -o reports --show
```

To install it as a real console command (optional):

```bash
pip install .            # or: pip install -e .[dev]
warden scan owner/repo -o reports
```

To get the most value, install the engines you care about so they run instead of
being skipped — see [docs/engines.md](docs/engines.md). In a fresh environment
with none installed, `builtin` heuristics still scan the repo and produce
deterministic findings.

---

## Example run

```
$ python3 -m warden scan ./demo-app -o reports -f json,markdown,sarif,html

Warden scan complete for ./demo-app
  engines ran/skipped: 1/6
    - gitleaks: skipped ('gitleaks' not found on $PATH. ...)
    - ...
  findings: 8 (raw 11, 3 deduplicated)
  by severity: high=4, medium=4
  wrote reports/report.json
  wrote reports/report.md
  wrote reports/report.sarif
  wrote reports/report.html
```

---

## Report formats

| `-f` value  | File      | Use |
|-------------|-----------|-----|
| `json`      | `report.json`  | Canonical machine-readable output (`ScanResult.to_dict()`). |
| `markdown`  | `report.md`    | Human summary grouped by severity — ideal for a PR comment. |
| `sarif`     | `report.sarif` | [SARIF 2.1.0](https://docs.oasis-open.org/sarif/sarif/v2.1.0/) for GitHub Code Scanning & other tools. |
| `html`      | `report.html`  | Self-contained, offline-viewable dashboard. |

GitHub already accepts third-party SARIF, so the SARIF output can be uploaded to
GitHub **Code Scanning** (via the `api.github.com/repos/{owner}/{repo}/code-scanning/sarifs`
endpoint or the `upload-sarif` action) to surface findings in the existing
security UI without another dashboard.

---

## Configuration

Warden finds a `warden.json`/`warden.toml`/`.warden.toml` inside the scanned repo
automatically, or you can point the CLI at one with `--config`. It controls which
engines run, severity thresholds/overrides, and include/exclude paths.

Example `warden.toml`:

```toml
min_severity = "medium"
engine_timeout = 900

[engines.semgrep]
enabled = true

[engines.checkov]
enabled = false

[engines.gitleaks]
binary = "/usr/local/bin/gitleaks"

# raise/lower a specific finding
[severity_overrides]
"gitleaks:aws-access-token" = "critical"
```

See [docs/config.md](docs/config.md) for the full reference. A minimal example is
also shipped as [`warden.example.toml`](warden.example.toml).

---

## Engines

| Engine | Category | Default binary | What it scans |
|--------|----------|----------------|----------------|
| **gitleaks**  | secrets     | `gitleaks`    | Hard-coded credentials & secrets (git + working tree). |
| **semgrep**   | code        | `semgrep`     | Source-code SAST rules. |
| **osv-scanner** | dependency | `osv-scanner` | Known vulns in dependency manifests via the OSV database. |
| **trivy**     | dependency / container / iaac | `trivy` | `fs` scan: dependencies, secrets, and misconfigurations. |
| **checkov**   | iaac        | `checkov`     | Terraform / K8s / Dockerfile / cloud misconfiguration. |
| **zizmor**    | actions     | `zizmor`      | GitHub Actions & CI/CD workflow security. |
| **builtin**   | heuristic   | *(none)*      | Pure-stdlib fallback heuristics (always available). |

Each engine adapter knows how to *run* its tool and *parse* its native output
into the shared model. Adding a scanner = writing one small adapter and
registering it — the pipeline, dedup, and reporters stay untouched. See
[docs/engines.md](docs/engines.md).

> **Note on engines:** Warden v0.1 executes engines as local binaries. The config
> exposes a `containerize` flag as forward-compatibility for Docker execution,
> which is a v0.1.x roadmap item. This sandbox has none of the external engine
> binaries installed, so the demo exercises the pure-stdlib `builtin` path.

---

## Project layout

```
warden/
├── models.py            # the single Finding/Severity/Category/ScanResult schema
├── config.py            # WardenConfig (engines, severity, paths) + loaders
├── repository.py        # GitHub clone / local-dir acquisition
├── util.py              # subprocess, binary discovery, source-file walking
├── orchestrator.py      # pipeline: engines -> normalize -> enrich -> dedup
├── engines/             # one adapter per scanner + builtin fallback + registry
├── intelligence/        # deterministic enrich (snippets) + deduplication
├── reports/             # json / markdown / sarif / html writers
├── api.py               # Python API:  warden.scan(...)
├── cli.py               # command line
└── demo.py              # generate a deliberately-vulnerable demo repo
tests/                   # stdlib unittest (no third-party deps required)
docs/                    # architecture, engines, config, roadmap
```

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the full picture and how it
maps onto the longer-term v0.2/v0.3 roadmap (AI correlation, healthcare/AI-safety
scanner, autonomous verification loop).

---

## Roadmap

- **v0.1 (this)** — Universal Repository Scanner: deterministic multi-engine scan
  → normalize → deduplicate → JSON/Markdown/SARIF/HTML.
- **v0.2** — AI correlation/triage over normalized findings (LLM as *interpreter
  of evidence*, never as source of truth): attack-path reasoning, risk ranking,
  fix recommendations, patch generation + re-scan verification.
- **v0.3** — Healthcare & AI/LLM-safety scanner: PHI/PII leakage, logging of
  patient data, unsafe LLM prompts, prompt injection, RAG data leakage,
  excessive agent permissions, FHIR API security, audit logging, encryption
  configuration, and AI clinical-safety checks.

---

## Development

```bash
# run the (stdlib, no-dependency) test suite
python3 -m unittest discover -s tests -v

# type metadata file is included (warden/py.typed)
```

## License

[MIT](LICENSE) © Dr. Ata.
