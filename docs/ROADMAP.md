# Warden roadmap

Warden v0.1 is milestone one of a larger platform. This note captures the
intended trajectory and, importantly, the *design constraints* that keep the
platform trustworthy — especially if it ever targets healthcare software.

## Milestones

### v0.1 — Universal Repository Scanner ✅ (this repo)

Deterministic, auditable, dependency-light scanning foundation:

- GitHub-URL or local-repo acquisition
- engine adapters: gitleaks, semgrep, osv-scanner, trivy, checkov, zizmor
  (+ a pure-stdlib `builtin` fallback)
- one normalized finding schema → deduplication/correlation
- JSON / Markdown / SARIF / HTML reports

### v0.2 — AI correlation & remediation

The AI layer is an **interpreter of deterministic evidence**, not a scanner:

```
normalized evidence → repository context → exploitability → LLM reasoning
→ risk ranking → fix recommendation → patch → sandbox re-scan → verified PR
```

Planned capabilities:

- cross-finding **attack-path / correlation** reasoning (e.g. a reachable
  SQL-injection near an exposed endpoint) rather than dumping hundreds of alerts
- explain + prioritize with a rationale tied back to concrete scanner evidence
- fix recommendation and **patch generation**
- autonomous **verification loop**: generate patch → run in isolated branch/container
  → run tests → re-scan → keep patch only if the vulnerability is gone → open PR

Guardrail: the LLM must never be the source of truth. Deterministic scans and
their evidence gate every AI claim.

### v0.3 — Healthcare & AI/LLM safety scanner

The differentiating niche:

- API / auth / authorization security, secrets, dependency vulnerabilities
- **PHI/PII leakage**, logging of patient data, hard-coded patient identifiers
- unsafe LLM prompts, **prompt injection**, RAG data leakage,
  excessive agent permissions, MCP/tool security
- **FHIR API security**, audit logging, encryption configuration
- Docker/Kubernetes security
- **AI clinical-safety checks** — where medical domain expertise is a real edge
  that general security-tool vendors usually lack

Static AI-security (e.g. custom rules over the LLM-app surface) and, where a
running app exists, dynamic red-teaming (e.g. `garak`) give two complementary
layers.

## Design principles that persist

1. **Deterministic first.** Scanners → evidence → AI interpretation.
2. **One normalized schema.** Everything downstream consumes the v0.1 model.
3. **Auditability.** A claim in a report can always be traced to engine evidence.
4. **Redaction.** Real secrets never enter reports or AI context verbatim.
5. **GitHub-native.** SARIF upload → Code Scanning surfaces findings where
   developers already live; no new dashboard required.

## Shipping the platform

Turnkey GitHub integration (webhooks, checks, PR comments, SARIF upload) and the
AI/clinical-safety engines are natural follow-on packages that sit cleanly on the
v0.1 core.
