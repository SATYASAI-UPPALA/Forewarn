# Forewarn

**Autonomous, predictive multi-agent Security Operations Centre (SOC) for AWS, Azure, GCP, GitHub, and Kubernetes.**

Forewarn combines a LangGraph orchestrator hub, stateful long-lived agents, and time-boxed short-lived specialist agents under a fixed-rule policy engine. It discovers assets and identities, builds a security knowledge graph, predicts attack paths before an alert fires, and runs response actions safely in **dry-run mode** until live handlers are explicitly enabled.

[![License: AGPL v3](https://img.shields.io/badge/License-AGPL_v3-blue.svg)](LICENSE)
![Commercial License](https://img.shields.io/badge/Commercial_License-Available-0D9488)
![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB)
![Frontend](https://img.shields.io/badge/Frontend-React%2018%20(No%20Build)-61DAFB)
![Engine](https://img.shields.io/badge/Engine-LangGraph-1C3C3C)

---

## Key Features

- **LangGraph Orchestrator & Multi-Agent Suite** — 1 hub orchestrator, 12 core long-lived agents with persistent SQLite memory, 5 preventive layer agents, and 10 short-lived specialist types (`backend/soc/agents/`).
- **Preemptive Cyber Defence & Knowledge Graph** — Continuous asset discovery across 8 domains, local host scanning, CVE/KEV/EPSS enrichment, and attack path ranking toward crown-jewel assets (`backend/soc/discovery.py`, `backend/soc/knowledge_graph.py`, `backend/soc/preventive.py`).
- **Identity Behaviour & Attack Paths** — Baselines per identity and host from Azure Activity Logs, Windows logons, and Entra sign-ins; joins behavioural departures with Azure RBAC roles and open vulnerabilities (`backend/soc/identity_paths.py`, `backend/soc/identity_response.py`).
- **Network Defence** — Ingests Azure VNet flow logs or pushed JSON flows to detect port sweeps, admin-port probing, new lateral paths, beaconing, and egress spikes (`backend/soc/netflow.py`).
- **Multi-Account Onboarding & Scoping** — Connect Azure subscriptions via app registration (client secrets encrypted with Windows DPAPI when available) and filter console views per account (`backend/soc/onboarding.py`, `backend/soc/account_scope.py`, `onboarding.html`).
- **Bounded Autonomy & Fixed-Rule Policy** — Every response action passes through `Policy` and `Gateway` (`backend/soc/policy.py`). Level 3 actions (`disable_account`, `enable_account`, `reset_password`, `apply_patch`, etc.) always require human approval, and `protected_identities` are never auto-disabled.
- **Interactive Web Console & Welcome Tour** — Zero-build React 18 + HTM interface with two scripted demo tenants, a **Live backend** mode, an animated Welcome tour (`#welcome`), and a real-time SSE event stream.

---

## Architecture

```
Cloud / Log Sources (AWS, Azure, GCP, GitHub, Falco, Flow Logs, KEV/EPSS)
        │
        ▼
Normalizer (7 formats → 1 alert schema) ──► LangGraph Orchestrator Hub
                                                  │
                 ┌────────────────────────────────┼────────────────────────────────┐
                 ▼                                ▼                                ▼
     Long-lived Agents (17)           Short-lived Specialists (10)       Knowledge Graph & Store
   (FP, Correlation, Behaviour,      (Triage, Investigators, Hunt,        (SQLite + checkpoints,
    Attack Path, Vuln, Intel,         Exposure, Patch, Containment,        Attack chains, Memory)
    Deception, Hardening, KB,         Verification, Case Report,
    Preventive Layer...)              Zero-Day Mitigation)
                 │                                │
                 └───────────────┬────────────────┘
                                 ▼
                  Fixed-Rule Policy Engine & Tool Gateway
                (Auto L1/L2 · Human Approval L3 · Dry-Run)
```

---

## Quick Start

### 1. Prerequisites
- **Python 3.10+** (tested on Python 3.12)
- *(Optional)* Cloud credentials (Azure app registration / AWS read-only role)
- *(Optional)* LLM API key (`NVIDIA_API_KEY` or `ANTHROPIC_API_KEY`) for model-assisted reasoning; without a key, agents run deterministically on fixed rules.

### 2. Install Dependencies

```bash
pip install -r backend/requirements.txt
```

Core packages in [`backend/requirements.txt`](backend/requirements.txt): `langgraph`, `langgraph-checkpoint-sqlite`, `networkx`, `anthropic[vertex]`, `boto3`, and `azure-identity`.

### 3. Run the Application

```bash
python backend/run.py
```

By default, the backend binds to `http://127.0.0.1:8787` and serves both the API and the UI:

| URL | Page |
|---|---|
| `http://127.0.0.1:8787/console` | Landing site & interactive SOC console |
| `http://127.0.0.1:8787/console#welcome` | Animated Welcome tour |
| `http://127.0.0.1:8787/onboarding` | Azure subscription onboarding |
| `http://127.0.0.1:8787/demo` | Preventive SOC demo |
| `http://127.0.0.1:8787/` | Live backend state page |

> On Windows, you can also run [`start_demo.cmd`](start_demo.cmd) (pass `--fresh` to wipe `backend/data` and start clean).

### 4. Send Sample Alerts *(Optional)*

```bash
python backend/tools/send_test_alerts.py
```

To run the frontend separately as a static server instead:

```bash
python -m http.server 4173
# Open http://localhost:4173
```

---

## Configuration

Main configuration lives in [`backend/config.json`](backend/config.json) (override with the `SOC_CONFIG` environment variable):

- `port` / `bind` — HTTP listen address (defaults to `127.0.0.1:8787`).
- `engine` — `langgraph` (default) or `standard`.
- `autonomy` / `execute` — Toggle autonomous execution and global live mode (`execute` defaults to `false`).
- `live_actions` / `protected_identities` — Per-action live opt-in and accounts excluded from automated disable.
- `llm` — Provider (`auto`, `nvidia`, `anthropic`, `vertex`) and model names.
- `azure` / `aws` / `network` — Connector and VNet flow-log settings.
- `SOC_API_TOKEN` *(env var)* — Require `Authorization: Bearer <token>` on all `POST` endpoints.

> **Important:** Never commit API keys or secrets. `credentials.json`, `.env`, `keys.json`, and `backend/data/` are ignored in [`.gitignore`](.gitignore).

For full API routes, connector setup, and log forwarders, see [`backend/README.md`](backend/README.md) and [`forwarders/README.md`](forwarders/README.md).

---

## Key API Endpoints

| Method & Path | Purpose |
|---|---|
| `GET /api/health` | Service status, engine, model, connectors, and account scope |
| `GET /api/agents` | Orchestrator, long-lived agents, short-lived types, and runs |
| `GET /api/alerts`, `/api/cases`, `/api/findings`, `/api/approvals`, `/api/actions`, `/api/events` | Query state (`?limit=`, `?account=<sub-id>`) |
| `GET /api/discovery` | Asset discovery snapshot (supports `?account=`) |
| `GET /api/knowledge-graph` | Live security knowledge graph (supports `?account=`) |
| `GET /api/behaviour` | Identity baselines and departures |
| `GET /api/identity-paths` | Identity × vulnerability attack paths |
| `GET /api/network` | Flow monitoring and anomalies |
| `GET /api/onboarding`, `POST /api/onboarding` | List, test, connect, or remove Azure subscriptions |
| `POST /api/alerts`, `/api/logs/ingest` | Ingest alerts or raw cloud logs (7 formats) |
| `POST /api/flows` | Push network flow records |
| `POST /api/approvals/{id}` | Approve or decline a pending action |
| `POST /api/actions/{id}/undo` | Re-enable an account after a live `disable_account` |
| `POST /api/cases/{id}/close` | Close a case with a human verdict |
| `POST /api/autonomy` | Pause or resume autonomous actions |
| `GET /api/stream` | Server-Sent Events (SSE) live update stream |

---

## Project Structure

```text
.
├── index.html               # Single-file entry for the React 18 + HTM console
├── onboarding.html          # Standalone Azure onboarding page
├── start_demo.cmd           # Windows launcher (--fresh to reset state)
├── frontend/
│   ├── App.js               # Main console shell, routing, live polling, account scope
│   ├── components/          # Reusable UI, AccountSwitcher, AgentFlow, KG visualizers
│   ├── views/               # Console views, LandingSite, WelcomeTour, Behaviour, Paths
│   ├── lib/                 # API client, HTM/React bindings, formatting, icons
│   ├── styles.css           # Console theme & layout styles
│   └── tour.css             # Welcome tour theme & flow animations
├── backend/
│   ├── run.py               # Backend entry point
│   ├── config.json          # Runtime configuration
│   ├── requirements.txt     # Python dependencies
│   ├── soc/                 # API, LangGraph hub, agents, connectors, policy, KG, onboarding
│   └── tools/               # Test alert sender & Azure end-to-end helper
├── forwarders/              # AWS Lambda, Azure Function, Fluent Bit, and Vector forwarders
├── docs/                    # Architecture blueprints
├── LICENSE                  # GNU AGPL-3.0 License
├── SECURITY.md              # Vulnerability disclosure policy
└── README.md
```

---

## Current Status & Security Notes

- **Verified locally (no cloud account required):** LangGraph orchestrator, all rule-mode agents, policy engine, approvals, SQLite audit log, local host discovery, CISA KEV refresh, REST API, SSE stream, Welcome tour, and interactive console.
- **Requires credentials / live setup:** Cloud connectors (Azure/AWS), Entra sign-in polling, live account disable/enable, and LLM reasoning (falls back cleanly to fixed rules when off).
- **Security boundary:** The server binds to `127.0.0.1` by default. Set `SOC_API_TOKEN` before exposing write endpoints beyond localhost; read endpoints are unauthenticated and should be placed behind an authenticating reverse proxy in shared environments.
- **Placeholder names:** "Forewarn", "Meridian Bank", and "Asteria Retail" are placeholders.

---

## License

Forewarn is **dual-licensed**:

1. **Open Source — GNU Affero General Public License v3.0 (AGPL-3.0)**
   You may use, study, modify, and distribute this software under the terms of the [`LICENSE`](LICENSE) file. If you modify Forewarn and make it available to users over a network (including as a hosted or SaaS service), you must release your modified source code under AGPL-3.0.
2. **Commercial License**
   If you want to embed, modify, or host Forewarn internally or as a commercial product without AGPL-3.0 copyleft obligations, a separate commercial license is available. Contact the repository owner (**Satya sai uppala**) via GitHub ([`SATYASAI-UPPALA/HotHouse`](https://github.com/SATYASAI-UPPALA/HotHouse)) to request commercial licensing terms.

> **Contributor note:** External contributions are accepted with the understanding that they may be distributed under both the AGPL-3.0 and commercial licenses (add a CLA before accepting third-party pull requests for commercial redistribution).
