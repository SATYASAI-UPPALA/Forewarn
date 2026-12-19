# Security Policy

## Supported Versions

Security fixes are provided on the latest commit of the `main` branch.

## Reporting a Vulnerability

If you discover a security vulnerability in Forewarn, **please do not open a public GitHub issue**.

Instead, report it privately using GitHub's **Private Vulnerability Reporting** (under the repository's **Security → Advisories** tab) or contact the repository owner directly via [`SATYASAI-UPPALA/Forewarn`](https://github.com/SATYASAI-UPPALA/Forewarn).

Please include:
- A clear description of the issue and potential impact
- Steps to reproduce or a minimal proof of concept
- Affected file(s), endpoint(s), or configuration

## Operational Security Defaults

- The backend binds to `127.0.0.1` by default.
- Set `SOC_API_TOKEN` before exposing write (`POST`) endpoints beyond localhost, and place read endpoints behind an authenticating reverse proxy.
- Keep `execute: false` until you have tested individual response handlers safely in dry-run mode.
- Never commit API keys, cloud credentials, or client secrets (`credentials.json`, `.env`, `keys.json`, and `backend/data/` are ignored by `.gitignore`).
