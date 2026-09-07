# Warden architecture

This document explains how Warden v0.1 is built, why it is shaped this way, and
how it maps onto the longer-term platform roadmap (AI correlation, healthcare /
AI-safety scanning, and an autonomous remediation loop).

## Core principle

> **Do not let the model be the source of truth.**
> Deterministic scanners → evidence → normalization → AI *interpretation*.
> Not: repository → model → "looks insecure".

Everything in v0.1 sits **below** the AI layer and is fully reproducible. The AI
correlation/remediation engine is a planned v0.2 stage that consumes the exact
output this milestone produces; it will never replace detection.

## Data model (`warden/models.py`)

Every engine's native output is normalized into a single `Finding`:

| Field        | Meaning |
|--------------|---------|
| `engine`     | which scanner produced it (`gitleaks`, `semgrep`, `osv`, `trivy`, `checkov`, `zizmor`, `builtin`) |
| `rule_id`    | the engine's own rule/check id |
| `title` / `message` | short + full human description |
| `severity`   | normalized enum: `info|low|medium|high|critical` |
| `category`   | normalized enum: `secrets|code|dependency|container|iaac|actions|heuristic|unknown` |
| `location`   | `file`, 1-based start/end line & column, snippet |
| `cwe` / `cvss` | CWE id and optional CVSS score |
| `remediation` | suggested fix if the rule carries one |
| `confidence`  | normalized `low|medium|high` |
| `metadata`    | engine-specific evidence kept for triage |
| `duplicate_of`| set by the deduplicator to point at the representative |

`Severity` maps tolerant string normalization (`error`→high, `warning`→medium,
…). Locations keep SARIF-compatible 1-based coordinates.

## Pipeline (`warden/orchestrator.py`)

```
acquire repo  (repository.py)
     │  GitHub URL → clone (shallow)  |  local path → use as-is
     ▼
for each configured engine (engines/*):
     run adapter → raw output → parse → normalize to Finding[]
     ▼  per finding: relativize path, apply include/exclude,
     ▼              severity override, drop below min_severity
collect all findings
     ▼
enrich snippets from on-disk source (intelligence/enrich.py)
     ▼
deduplicate / correlate (intelligence/dedup.py)
     ▼
ScanResult (models.py) → reporters (reports/*)
```

### Engine adapters (`warden/engines/`)

One class per scanner. Each knows (a) how to run the tool locally, (b) how to
read its output, and (c) how to parse it into `Finding`s. The base class
(`engines/base.py`) provides availability checks so a missing binary yields a
clean `skipped` result, never a crash or a lie. Adapters live in:

* `secrets.py`      — gitleaks (array of leak objects)
* `code.py`         — semgrep (`results[]` with `check_id`/`extra`)
* `dependencies.py` — osv-scanner (`results[].packages[].vulnerabilities`)
* `containers.py`   — trivy `fs` (dependencies / misconfig / secrets)
* `iac.py`          — checkov (list of `{check_type, results}`)
* `actions.py`      — zizmor (`--format=json` v1 findings)
* `builtin.py`      — pure-stdlib regex heuristics (fallback, deterministic)

New scanners are added by writing one adapter and registering it in
`engines/__init__.py`; nothing else changes.

### Deduplication (`warden/intelligence/dedup.py`)

Deterministic correlation across engines using two strategies:

1. **Dependency findings** are unioned whenever they share a canonical
   vulnerability identifier (`CVE-`, `GHSA-`, `GO-`, `RUSTSEC-`, `PYSEC-`, …),
   so the same CVE from OSV-Scanner and Trivy collapses to one finding.
2. **Secrets at the same location** (same file + line) flagged by more than one
   engine collapse to one.
3. **Everything else** collapses only when it is the exact same engine + rule +
   category + file + line (a true duplicate).

For each equivalence class the highest-severity finding becomes the
*representative*; the others are retained with `duplicate_of` set so no evidence
is lost and an audit report can still show them. Correlation that needs
*judgment* (e.g. chaining a secret + a reachable SQLi into an attack path) is
deliberately left to the v0.2 AI stage.

## Reports (`warden/reports/`)

A tiny registry maps format names to writer classes. Writers only consume the
`ScanResult` model, so they are engine-agnostic.

* `json_report.py` — full `ScanResult.to_dict()`.
* `markdown.py`    — severity-grouped summary (good for CI/PR).
* `sarif.py`       — SARIF 2.1.0 with repo-relative URIs and `security-severity`
  properties, ready for GitHub Code Scanning.
* `html.py`        — offline-viewable dashboard with inline CSS (no CDN).

## Repository acquisition (`warden/repository.py`)

Accept `https://github.com/o/r`, `git@github.com:o/r.git`, `o/r`, or a local
directory. Remote targets are cloned shallowly (branch `--ref`, depth 1) into a
temp (or `--workdir`) directory, their metadata (`head_commit`, `head_branch`)
is recorded on the `ScanResult`, and temporary clones are cleaned up afterwards.

## Configuration (`warden/config.py`)

A single `WardenConfig` drives a scan: per-engine `EngineSettings`, global
`min_severity`, include/exclude paths, and per-finding `severity_overrides`
(`"engine:rule_id"` → severity). Loaded from JSON or a dependency-free
TOML-subset, discovered in-repo automatically or passed via `--config`. Parsing
severity strings reuses the same tolerant `severity_from` as the model.

## Security & privacy stance

* **Secrets are redacted before any report is written.** Engine snippets and
  metadata store a redacted view; the real value exists only transiently in the
  scanner process.
* **No third-party data exfiltration.** Engines are invoked locally against the
  checkout. (osv-scanner/trivy query public vulnerability databases by design —
  that is their function and it is inherent to SCA.)

## Roadmap mapping

```
v0.1 (this):  engines → normalize → dedup → JSON/Markdown/SARIF/HTML
      │
v0.2:         AI correlation/triage/remediation over normalized evidence
      │         (explain, prioritize, correlate, suggest fix, verify fix)
v0.3:         Healthcare + AI/LLM safety scanner + clinical-safety checks
      │
GitHub:       SARIF upload → Code Scanning; PR-comment findings
```

The v0.1 output is the stable interface all of those later stages consume.
