# Contributing to Forewarn

Thank you for your interest in contributing to Forewarn!

## Contributor License Agreement (Dual Licensing)

Forewarn is **dual-licensed** under **AGPL-3.0-only** ([`LICENSE`](LICENSE)) and a **Commercial License** ([`LICENSE-COMMERCIAL.md`](LICENSE-COMMERCIAL.md)).

Because of this dual-license model, **before any pull request can be merged**, you confirm that:

1. Your contribution is your own original work (or you have the legal right to submit it).
2. You grant **Satya sai uppala** (the project maintainer and copyright holder) a perpetual, worldwide, non-exclusive, royalty-free, irrevocable copyright and patent license to use, modify, reproduce, distribute, sublicense, and relicense your contribution under **both** the GNU AGPL-3.0 and any commercial license offered for Forewarn.
3. You understand that your contribution will remain publicly available in the open-source repository under AGPL-3.0.

*(If you do not agree to these terms, please do not submit a pull request.)*

## How to Contribute

1. Fork the repository and create a branch from `main` (e.g., `feat/...` or `fix/...`).
2. Keep changes focused and minimal.
3. **Never commit secrets, API keys, real emails, tenant IDs, subscription IDs, or `backend/data/`.**
4. Run the local verification checks before opening a PR:

```bash
# Python backend syntax check
python -m compileall -q backend

# Automated E2E-01..E2E-15 acceptance suite
python backend/tools/test_e2e_azure.py

# Frontend JavaScript syntax check (macOS / Linux)
find frontend -name '*.js' -print0 | xargs -0 -n1 node --check
```

5. Use clear [Conventional Commits](https://www.conventionalcommits.org/) (`feat:`, `fix:`, `docs:`, `chore:`, `refactor:`, `test:`).
6. Open a pull request against `main` and complete the PR checklist (CI must pass before merge).

## Reporting Security Issues

Do **not** report security vulnerabilities through public issues or pull requests. Follow [`SECURITY.md`](SECURITY.md).
