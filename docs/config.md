# Configuration

A scan is driven by a single `WardenConfig` (`warden/config.py`). Warden looks
for `warden.json`, `warden.toml`, or `.warden.toml` inside the scanned
repository and loads it automatically (disable with `--no-discover-config`), or
you can point the CLI at a file with `--config <path>`.

Config can be written in **JSON** (canonical) or a small, dependency-free
**TOML subset** (sections like `[engines.<name>]`, scalar keys, string / int /
bool values, `#` comments).

## Top-level keys

| Key | Type | Default | Meaning |
|-----|------|---------|---------|
| `engines` | map of `EngineSettings` | all on | per-engine settings (see below) |
| `min_severity` | string | `"info"` | drop findings strictly below this (`info/low/medium/high/critical`) |
| `context_lines` | int | `2` | source lines kept around a finding snippet |
| `include_paths` | list[str] | `[]` | only findings under these prefixes (`""` = whole repo) |
| `exclude_paths` | list[str] | `[]` | skip findings under these prefixes |
| `severity_overrides` | map | `{}` | `"engine:rule_id"` → severity name |
| `engine_timeout` | int | `600` | per-engine timeout (seconds) |
| `builtin_heuristics` | bool | `true` | run the pure-stdlib fallback engine |

## Engine settings

| Key | Type | Default | Meaning |
|-----|------|---------|---------|
| `enabled` | bool | `true` | turn the engine on/off |
| `binary` | string | `null` | absolute path to the tool (falls back to `$PATH`) |
| `containerize` | bool | `false` | reserved: Docker execution (planned) |
| `image` | string | `null` | reserved: container image override |
| `extra_args` | list[str] | `[]` | extra CLI args appended to the tool |

## Example `warden.toml`

```toml
min_severity = "medium"
engine_timeout = 900
context_lines = 3

# only scan app code and infra
include_paths = ["app/", "infra/"]
exclude_paths = ["app/tests/", "node_modules/"]

[engines.gitleaks]
enabled = true
binary = "/usr/local/bin/gitleaks"

[engines.semgrep]
enabled = true
extra_args = ["--config", "p/security-audit"]

[engines.checkov]
enabled = false

[severity_overrides]
"gitleaks:aws-access-token" = "critical"
"semgrep:python.lang.security.audit.eval-usage.eval-usage" = "low"
```

## Severity override matching

The override key is `"<engine>:<rule_id>"`. Rule ids are the engine's native ids
that appear in reports (`warden report.json` → `findings[].rule_id`). The
value is any severity string handled by Warden's tolerant mapper
(`critical/high/medium/low/info`, and tool-ish words like `error`/`warning`).
