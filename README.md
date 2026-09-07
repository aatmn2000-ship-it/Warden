# Warden

**The clinical command board for the ward.**

Paper sick-lists go missing. WhatsApp handovers bury the sickest patient under a meme. Night jobs die on a torn sheet in a coat pocket. Warden is the board that should already exist at 03:00: census, acuity, jobs, SBAR, on-call names — one surface, one audit trail.

This repository is a **market-ready V1**: branded product, priced offering, runnable demo, tests, Docker, and a security posture a hospital IT lead can read without wincing.

```
Night team
    │  unlocks the ward with a team PIN
    ▼
Board  — beds ranked by acuity, not alphabet
Jobs   — stat / urgent / routine, owned, closable
Obs    — NEWS2-style score used as a workflow signal
SBAR   — attributable handover against the patient
Audit  — who changed what, on this shift
```

## Who it is for

| Buyer | Why they pay |
|---|---|
| Ward / CCU lead | Stops overnight harm that comes from lost tasks, not from lack of knowledge |
| Residency program | Teaches a standard handover instead of folklore |
| Hospital operations | Cheap compared with a full EHR module; deployable this month |

It is **not** an EHR, **not** a medical device, and **not** a diagnosis engine. It is operations software designed by a cardiology resident.

## Quick start

Python 3.11+. No third-party packages.

```bash
python -m warden.app
```

Open [http://127.0.0.1:8080](http://127.0.0.1:8080). Demo team PIN: `4821`.

```bash
python -m unittest discover -s tests -v
docker compose up --build
```

## Product

- **Landing + app in one service.** The public page sells. The demo ward is one PIN away.
- **Synthetic cardiology census** so you can show a CCU without touching real patients.
- **NEWS2-compatible scoring** as a *board signal* — documented as non-diagnostic.
- **Jobs and SBAR** with an append-only event log.
- **Hospital-shaped packaging:** PIN gate, Docker volume for the database, MIT license, security note, pricing.
- **Zero-dependency runtime** so a registrar can start it on a ward laptop.

## Repository layout

| Path | Purpose |
|---|---|
| `warden/app.py` | HTTP service and JSON API (stdlib) |
| `warden/store.py` | SQLite persistence |
| `warden/scoring.py` | NEWS2-style score + clinical flags |
| `warden/seed.py` | Synthetic CCU patients |
| `warden/static/index.html` | Marketing site + ward board |
| `tests/` | Scoring + API contract tests |
| `docs/` | Market, sales, and roadmap |

## Commercial terms (V1 list prices)

| Plan | Price | Includes |
|---|---|
| Ward | $149 / month | One ward, unlimited seats on that ward |
| Hospital | $799 / month | All wards, audit export, named contact |
| Enterprise | Custom | On-prem, DPA, training, residency rollout |

Prices are starting list, not a contract. Change them in `docs/MARKET.md` when you have a first hospital conversation.

## Compliance stance

Warden ships in **demo mode** with invented patients (`Patient A` …). A production hospital must:

1. Run it on the hospital network or a BAA/DPA-covered host.
2. Change `WARDEN_TEAM_PIN`.
3. Decide what identifiers are allowed on the board (initials vs full name is a local policy).
4. Treat the SQLite file as identifiable if real names are entered.

See [SECURITY.md](SECURITY.md).

## GitHub metadata

Description this repository should carry:

```
The clinical command board for the ward — acuity, jobs, SBAR handover, and an audit trail.
```

Topics: `healthcare` `clinical-operations` `handover` `cardiology` `ward` `night-float`

## License

MIT. Copyright (c) 2026 Dr. Ata.
