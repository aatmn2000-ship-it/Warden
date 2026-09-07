# Contributing

This product is being taken to market. Changes should make a night registrar faster or a hospital buyer more confident. Cosmetic refactors without a user-facing reason wait.

1. Open an issue describing the ward problem, not the implementation.
2. Keep the public demo on synthetic patients only.
3. Do not add cloud vendor lock-in to V1.
4. Run `python -m unittest discover -s tests -v` before you push.
5. If you touch scoring, add a test. Scoring is the one place a silent break becomes a clinical-looking error.
