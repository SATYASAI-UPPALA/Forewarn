# Forewarn

**Autonomous, predictive multi-agent Security Operations Centre (SOC) for AWS, Azure, GCP, GitHub, and Kubernetes.**

Forewarn discovers hybrid assets, learns identity behaviour, pairs behavioural departures with real asset vulnerabilities into attack paths, and contains threats **before they reach critical data** — all governed by a fixed-rule policy engine with dry-run defaults and human approval for high-impact actions.

[![License: AGPL v3](https://img.shields.io/badge/License-AGPL_v3-blue.svg)](LICENSE)
[![Commercial License](https://img.shields.io/badge/Commercial_License-Available-0D9488)](LICENSE-COMMERCIAL.md)
![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB)
![Frontend](https://img.shields.io/badge/Frontend-React%2018%20(No%20Build)-61DAFB)
![Engine](https://img.shields.io/badge/Engine-LangGraph-1C3C3C)

![Forewarn Interactive Demo](docs/assets/demo.gif)

> **[Try it in 2 minutes →](docs/TRY_IT_IN_2_MINUTES.md)** · **[Welcome Tour](docs/assets/social-preview.png)** · **[Latest Release](https://github.com/SATYASAI-UPPALA/Forewarn/releases)**

---

## 1. The Problem It Mitigates

Modern security teams face five compounding failures:

- **Alert overload:** Real threats wait behind noisy, repetitive alerts while analysts manually triage the same benign patterns.
- **Reactive workflows start too late:** Traditional SOC operations wake up *after* initial access or exploitation has already occurred — when attackers are already moving laterally.
- **Blindness to zero-days & novel attacks:** Signature- and CVE-only tools miss unknown flaws and valid-credential abuse where no signature exists.
- **Fragmented multi-cloud visibility:** AWS, Azure, GCP, GitHub, and Kubernetes log in incompatible formats, making it hard to follow one identity or trace reachability to a crown jewel.
- **Unsafe or unverified automation:** AI assistants either only *suggest* actions (leaving the queue on humans) or risk taking destructive actions without deterministic guardrails.

---

## 2. The Gap Forewarn Fills

Most tools solve **one slice** of the problem and hand the correlation work back to analysts:

| Category | What They Typically Do | What Forewarn Does Differently |
|---|---|---|
| **UEBA tools** | Score risky users and raise alerts | Pairs identity behaviour with **reachable asset vulnerabilities** to show *where that identity can get to* — and cuts the path |
| **SIEM & SOAR** | React after alerts trigger playbooks | Works **before the alert** through continuous discovery, baseline learning, and path prediction |
| **Posture / CSPM tools** | List weaknesses and misconfigurations | Connects weaknesses to live identity activity and **contains active paths** |
| **AI copilots** | Suggest steps for people to execute | Runs specialized agents end-to-end **inside fixed-rule policy limits**, escalating only irreversible actions to humans |

### Where Work Starts in an Attack

```text
Exposure builds  ──►  Reconnaissance  ──►  Initial access  ──►  Lateral movement  ──►  Impact
▲                                          ▲
│                                          │
Forewarn starts here                       Traditional SOC starts here
(cuts exposure & predicts next hops)       (after the attacker is already in)
```

---

## 3. How It Works (End-to-End Flow)

1. **Discover & Normalize** — Unifies cloud inventories, local host state, identity roles, and 7 log formats (CloudTrail, GuardDuty, Azure, GCP Audit, GitHub Audit, Falco, and native JSON) into one alert and asset schema.
2. **Baseline & Scan** — Learns per-identity and per-host normal behaviour (hours, IPs, countries, machines, operations) while continuously matching assets against CISA KEV, FIRST EPSS, and cloud exposures.
3. **Correlate & Predict** — Joins behavioural departures, RBAC roles, network flow anomalies, and vulnerabilities in a security knowledge graph to identify choke points and predict the next hop toward crown-jewel assets.
4. **Decide & Contain (Bounded Autonomy)** — Proposes containment to a **deterministic policy engine** (no LLM in routing, policy, or execution). Safe reversible controls run automatically within rate and confidence caps; high-impact actions pause for human approval.
5. **Verify & Learn** — An independent Verification Agent confirms containment held. Closed cases feed the Knowledge Base Agent to sharpen future triage and suppress recurring noise.

---

## 4. Technical Architecture

```text
Cloud / Log Sources (AWS, Azure, GCP, GitHub, Falco, Flow Logs, KEV/EPSS)
        │
        ▼
Normalizer (7 formats → 1 schema) ──► LangGraph Orchestrator Hub (SQLite Checkpointer)
                                                  │
                 ┌────────────────────────────────┼────────────────────────────────┐
                 ▼                                ▼                                ▼
     Long-lived Agents (17)           Short-lived Specialists (10)       Knowledge Graph & Store
   (FP, Correlation, Behaviour,      (Triage, Investigators, Hunt,        (SQLite + graph state,
    Attack Path, Vuln, Intel,         Exposure, Patch, Containment,        Attack chains, Memory)
    Deception, Hardening, KB,         Verification, Case Report,
    Preventive Layer...)              Zero-Day Mitigation)
                 │                                │
                 └───────────────┬────────────────┘
                                 ▼
                  Fixed-Rule Policy Engine & Tool Gateway
                (Auto L1/L2 · Human Approval L3 · Dry-Run)
```

### Bounded Autonomy & Policy Tiers (`backend/soc/policy.py`)

| Tier | Mode | Actions | Guardrails |
|---|---|---|---|
| **Level 1** | Autonomous (when `autonomy: true`) | `apply_virtual_patch`, `close_port`, `restore_bucket_policy` | Reversible preventive fixes |
| **Level 2** | Conditional autonomous | `block_domain`, `block_ip`, `disable_access_key`, `isolate_host`, `quarantine_email`, `revoke_sessions`, `rotate_credentials` | Requires confidence `≥ threshold`, non-critical asset, and under hourly cap |
| **Level 3** | Always human-approved | `apply_patch`, `cmdb_reconcile`, `disable_account`, `enable_account`, `rebuild_host`, `remove_role`, `reset_password`, `suppress_rule` | Paused in approval queue; `protected_identities` are never auto-disabled |

### Core Technical Modules

- **Orchestration & Agents** (`backend/soc/agents/`) — `LangGraphOrchestrator` hub with SQLite checkpointing (plus standard `Orchestrator` fallback), 12 core long-lived agents, 5 preventive agents, and 10 time-boxed short-lived specialist types.
- **Discovery & Knowledge Graph** (`backend/soc/discovery.py`, `backend/soc/knowledge_graph.py`, `backend/soc/preventive.py`) — Multi-domain asset discovery, local host listening-port scan, contextual risk scoring `R = f(V, E, P, B, I, C)`, and crown-jewel attack chain computation.
- **Identity Behaviour & Attack Paths** (`backend/soc/identity_paths.py`, `backend/soc/identity_response.py`) — Baselines identities from Azure Activity Logs, Windows logons, and Entra sign-ins; joins departures with RBAC roles and vulnerabilities; supports reversible `disable_account` / `enable_account` actions.
- **Network Defence** (`backend/soc/netflow.py`) — Parses Azure VNet flow logs or pushed flow JSON to flag port sweeps, admin-port probing, new lateral paths, beaconing, and egress spikes.
- **Multi-Account Onboarding & Scoping** (`backend/soc/onboarding.py`, `backend/soc/account_scope.py`, `onboarding.html`) — Connects Azure subscriptions via app registration (client secrets encrypted with Windows DPAPI where available) and scopes console views per subscription.
- **Frontend Console & Welcome Tour** (`index.html`, `frontend/`) — Zero-build React 18 + HTM interface with two scripted demo tenants, **Live backend** mode, real-time SSE event stream, and an animated Welcome tour (`#welcome`).
- **Log Forwarders** (`forwarders/`) — Deployment adapters for AWS Lambda, Azure Functions, Fluent Bit, and Vector.

> **LLM safety boundary:** Optional model reasoning (Anthropic / Vertex AI / NVIDIA NIM) only enriches agent assessments. Alerts are treated as untrusted data, responses follow fixed schemas, and the model cannot suppress alerts, lower severity, grant verification passes, or execute actions directly.

---

## 5. Quick Start

### Prerequisites
- **Python 3.10+** (tested on Python 3.12)
- *(Optional)* Azure app registration or AWS read-only role
- *(Optional)* `NVIDIA_API_KEY` or `ANTHROPIC_API_KEY` for LLM-assisted reasoning (runs deterministically on fixed rules when unset)

### Install & Run

```bash
pip install -r backend/requirements.txt
python backend/run.py
```

By default, the server binds to `http://127.0.0.1:8787` and serves both the API and UI:

| URL | Page |
|---|---|
| `http://127.0.0.1:8787/console` | Landing site & interactive SOC console |
| `http://127.0.0.1:8787/console#welcome` | Animated Welcome tour |
| `http://127.0.0.1:8787/onboarding` | Azure subscription onboarding |
| `http://127.0.0.1:8787/demo` | Preventive SOC demo |
| `http://127.0.0.1:8787/` | Live backend state page |

> On Windows, you can also run [`start_demo.cmd`](start_demo.cmd) (`--fresh` resets `backend/data`).

### Optional: Send Sample Alerts or Serve Frontend Separately

```bash
python backend/tools/send_test_alerts.py   # push labelled sample alerts
python -m http.server 4173                 # optional static console at http://localhost:4173
```

### Azure App Registration Permissions (Connecting & Testing Assets)

To connect an Azure subscription via **`/onboarding`** (or [`backend/config.json`](backend/config.json)), create a Microsoft Entra ID **App Registration** with a client secret and assign **all** of the roles and permissions below for full asset discovery, detection, behaviour baselining, and L3 human-approved response capabilities.

#### Azure RBAC Roles (Subscription / Storage Scope)

| Role | Required | What It Enables |
|---|---|---|
| **`Reader`** | **Required** | Subscription visibility, asset discovery, NSGs, storage/AI configs, Activity Logs, RBAC role assignments, and Log Analytics workspace discovery |
| **`Security Reader`** | **Required** | Defender for Cloud alerts, assessments, and secure score |
| **`Storage Blob Data Reader`** | **Required** | Reading Azure VNet flow-log blobs from the flow-log storage account |

*(To collect Windows logon events `4624`, the workspace must also ingest `SecurityEvent` records into Log Analytics.)*

#### Microsoft Graph Application Permissions *(Admin Consent Required)*

| Permission | Required | Type | What It Enables |
|---|---|---|---|
| **`User.Read.All`** / **`Directory.Read.All`** | **Required** | Read-only | Enumerate Entra ID users & directory roles, and look up user accounts |
| **`AuditLog.Read.All`** | **Required** | Read-only | Read Entra ID sign-in logs (`auditLogs/signIns`) for identity behaviour baselines |
| **`User.EnableDisableAccount.All`** | **Required** | Write (L3 approval) | Execute live `disable_account` / `enable_account` actions |
| **`User.RevokeSessions.All`** | **Required** | Write (L3 approval) | Immediately revoke open sessions when disabling an account |

> **AWS note:** Use a read-only IAM role/credentials via the standard `boto3` chain (CloudTrail, GuardDuty, EC2 security groups).

---

## 6. Configuration & Key API Endpoints

Edit [`backend/config.json`](backend/config.json) (or point `SOC_CONFIG` at a separate local file):

- `port` / `bind` — HTTP listen address (default `127.0.0.1:8787`).
- `engine` — `langgraph` (default) or `standard`.
- `autonomy` / `execute` — Enable autonomous rules and global live actions (`execute` defaults to `false`).
- `live_actions` / `protected_identities` — Per-action live opt-in and accounts excluded from auto-disable.
- `llm` / `azure` / `aws` / `network` — Provider, connector, and VNet flow-log settings.
- `SOC_API_TOKEN` *(env var)* — Require `Authorization: Bearer <token>` on all `POST` endpoints.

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

See [`backend/README.md`](backend/README.md), [`forwarders/README.md`](forwarders/README.md), and [`docs/AZURE_AUTONOMOUS_SECURITY_BLUEPRINT.md`](docs/AZURE_AUTONOMOUS_SECURITY_BLUEPRINT.md) for deeper setup details.

---

## 7. Project Structure

```text
.
├── index.html               # Entry point for the React 18 + HTM console
├── onboarding.html          # Standalone Azure onboarding UI
├── start_demo.cmd           # Windows launcher (--fresh to reset state)
├── frontend/
│   ├── App.js               # Shell, routing, live polling, account scope
│   ├── components/          # Reusable UI, AccountSwitcher, AgentFlow, KG visualizers
│   ├── views/               # Console views, LandingSite, WelcomeTour, Behaviour, Paths
│   ├── lib/                 # API client, HTM/React bindings, formatting, icons
│   ├── styles.css           # Console theme & layout styles
│   └── tour.css             # Welcome tour theme & flow animations
├── backend/
│   ├── run.py               # Backend entry point
│   ├── config.json          # Runtime configuration (placeholders only)
│   ├── requirements.txt     # Python dependencies
│   ├── soc/                 # API, LangGraph hub, agents, connectors, policy, KG, onboarding
│   └── tools/               # Test alert sender & Azure E2E test suite
├── forwarders/              # AWS Lambda, Azure Function, Fluent Bit, and Vector forwarders
├── docs/                    # Blueprints, 2-minute quick-start, README assets
├── LICENSE                  # GNU AGPL-3.0 License
├── LICENSE-COMMERCIAL.md    # Commercial licensing terms overview
├── NOTICE                   # Copyright & third-party notices
├── CONTRIBUTING.md          # Contribution guide & dual-license CLA
├── SECURITY.md              # Vulnerability disclosure policy
└── README.md
```

---

## 8. Current Status & Security Notes

- **Verified locally (no cloud account required):** LangGraph orchestrator, all rule-mode agents, policy engine, approvals, SQLite audit log, local host discovery, CISA KEV refresh, REST API, SSE stream, Welcome tour, and interactive console.
- **Requires credentials / live setup:** Azure/AWS connectors, Entra sign-in polling, live account disable/enable, and LLM reasoning (falls back to fixed rules when off).
- **Security boundary:** Binds to `127.0.0.1` by default. Set `SOC_API_TOKEN` before exposing write endpoints beyond localhost, and put read endpoints behind an authenticating reverse proxy. See [`SECURITY.md`](SECURITY.md).
- **Placeholder names:** "Meridian Bank" and "Asteria Retail" are demo placeholder tenant names.

---

## License

Forewarn is **dual-licensed** (`AGPL-3.0-only` + Commercial):

1. **Open Source — GNU Affero General Public License v3.0 (AGPL-3.0)**
   You may use, study, modify, and distribute this software under the terms of [`LICENSE`](LICENSE). If you modify Forewarn and make it available to users over a network (including as a hosted or SaaS service), you must release your modified source code under AGPL-3.0.
2. **Commercial License**
   If you want to embed, modify, or host Forewarn internally or as a commercial product without AGPL-3.0 copyleft obligations, a separate commercial license is available — see [`LICENSE-COMMERCIAL.md`](LICENSE-COMMERCIAL.md).

See [`NOTICE`](NOTICE) for copyright and third-party vendor acknowledgements, and [`CONTRIBUTING.md`](CONTRIBUTING.md) for the Contributor License Agreement (CLA) covering dual-licensed contributions.
