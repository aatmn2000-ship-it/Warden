# Security and clinical-safety posture

Warden is **workflow software**. It is not a medical device, not a certified NEWS2 implementation for clinical decision-making, and not an electronic health record.

## What we promise in V1

- Demo dataset contains **no real patients**.
- Team PIN gates the live board (default `4821` — must be rotated).
- Events are append-only. Jobs and handovers are attributable to an actor string.
- No third-party analytics in the UI.
- Secrets belong in environment variables, never in the database seed.

## What a hospital must still do

- Host inside a controlled network or under a signed DPA/BAA.
- Replace the PIN with SSO / hospital IAM before wide rollout.
- Back up `/data/warden.db` with the same discipline as any identifiable store.
- Train users: the board does not replace bedside assessment or local escalation policy.
- Do not enter real identifiers into a public or shared demo instance.

## Reporting

Email the maintainer via the GitHub profile on this repository. Do not file public issues that contain patient data.

## Threat model (honest)

| Risk | V1 mitigation | V2 |
|---|---|---|
| Open demo PIN | Documented default, env override | SSO / magic-link per staff |
| SQLite on disk | Docker volume, local-first | Encrypted at rest + managed Postgres |
| Actor is a typed name | Sufficient for a single ward | Directory-backed identity |
| Score misread as diagnosis | Repeated UI + README disclaimer | Remove score or license as CDS |
