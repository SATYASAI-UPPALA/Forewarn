# Try Forewarn in 2 Minutes

No cloud account or API key required — Forewarn runs locally with deterministic rule-mode agents and dry-run safety defaults.

---

## Option A — Run with Docker *(fastest)*

```bash
docker run -p 8787:8787 -v forewarn-data:/app/backend/data ghcr.io/satyasai-uppala/forewarn:v0.2.0
```

## Option B — Run from Source *(or Release Zip)*

```bash
git clone https://github.com/SATYASAI-UPPALA/Forewarn.git
cd Forewarn
pip install -r backend/requirements.txt
python backend/run.py
```

---

## 2-Minute Walkthrough

1. **Overview page:** Open `http://127.0.0.1:8787/console`.
2. **Welcome tour (visual overview):** Click **Welcome tour** (`#welcome`) to see the animated end-to-end attack-path and deterministic policy flow diagrams.
3. **Create your Owner account:** Click **Register** (`#setup`), fill in your name, email, and a 10+ character password.
4. **Sign in:** You are redirected to **`#login`** — sign in to enter the main console with an `HttpOnly` session cookie.
5. **Explore the demo tenants:** Switch the top tenant dropdown between **Meridian Bank (demo)** and **Asteria Retail (demo)** to watch simulated incidents, findings, and approvals flow live.
6. **Send real alerts (Live backend mode):** Switch to **Live backend**, open **Ingest logs** (or press `Ctrl+K`), and paste sample JSON / CloudTrail / Azure / Falco events. Watch the LangGraph hub triage, correlate, and queue L3 human approvals in real time.
7. **Test invite-only RBAC:** Click **Team** in the bottom-left sidebar, invite a second email as `viewer` or `analyst`, and open the one-time `#invite=...` link in a private window.

---

## Ready for Real Cloud Accounts?

- **Azure:** Open `http://127.0.0.1:8787/onboarding` (see required RBAC and Microsoft Graph permissions in [`README.md`](../README.md#azure-app-registration-permissions-connecting--testing-assets)).
- **AWS / GCP / GitHub / Falco:** Configure forwarders from [`forwarders/README.md`](../forwarders/README.md).
- **Questions & ideas:** Share feedback in GitHub **Discussions** or open an issue!
