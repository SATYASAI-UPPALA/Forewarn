# Forewarn SOC Backend

A LangGraph hub-and-spoke multi-agent security operations service. One orchestrator hub routes every alert and finding across **17 long-lived agents** (12 core + 5 preventive layer) with persistent SQLite memory and **10 short-lived specialist types** spawned per job under timeouts.

## Install & Run

```bash
pip install -r requirements.txt
python run.py                      # http://127.0.0.1:8787
python tools/send_test_alerts.py   # optional: push labelled test alerts
python tools/test_e2e_azure.py     # run E2E-01..E2E-15 acceptance suite
```

Requires **Python 3.10+**. If `langgraph-checkpoint-sqlite` is not installed, `run.py` falls back to the standard `Orchestrator`.

### Environment Variables

| Variable | Default | Purpose |
|---|---|---|
| `SOC_CONFIG` | `backend/config.json` | Path to a custom JSON config file |
| `SOC_ENGINE` | `langgraph` | `langgraph` or `standard` |
| `BIND` | `127.0.0.1` | Bind interface (set `0.0.0.0` in containers) |
| `PORT` | `8787` | HTTP port |
| `SOC_API_TOKEN` | *(unset)* | Require `Authorization: Bearer <token>` on all `POST` endpoints |
| `SOC_AUTH_READS` | *(unset)* | Set `1` (with `SOC_API_TOKEN`) to also require Bearer auth on `GET /api/*` (except `/api/health`) |

## Pages Served

- `/console` — Interactive SOC console (and `/console#welcome` for the Welcome tour)
- `/onboarding` (and `/onboarding.html`) — Azure subscription onboarding
- `/demo` — Preventive SOC demo
- `/` — Live backend state page

To serve the frontend separately (`python -m http.server 4173` from the repo root), keep its origin in `cors_origins` inside `config.json`.

## Alert & Log Ingestion

`POST /api/alerts` and `POST /api/logs/ingest` normalize **7 formats** (CloudTrail, GuardDuty, Azure Activity/Defender, GCP Audit, GitHub Audit, Falco, and native JSON).

- **Persistent deduplication (`alert_dedup` SQLite table):**
  - Alerts carrying an external ID deduplicate for `ext_dedup_window_seconds` (default `86400`s / 24h).
  - Native alerts without an external ID deduplicate by SHA-256 content fingerprint `(source, rule, severity, category, title, entities)` for `dedup_window_seconds` (default `300`s / 5 min).

## Cloud & Response Safety

- See the root [`README.md`](../README.md) for the full Azure RBAC and Microsoft Graph permission table.
- All response actions go through the fixed-rule `Policy` and `Gateway` (`soc/policy.py`).
- `execute` defaults to `false` (dry-run). Individual handlers can be opted in via `live_actions` (e.g., `disable_account`, `enable_account`), always gated by Level 3 human approval and `protected_identities`.
- State lives in `data/soc.db` (SQLite). Delete `data/soc.db` to start clean.

## Layout

```text
run.py                    entry point (supports SOC_CONFIG, SOC_ENGINE, BIND, PORT)
config.json               runtime configuration (placeholders only)
requirements.txt          Python dependencies
soc/
  api.py                  HTTP API, SSE stream, static serving
  store.py                SQLite store, agent memory, persistent alert_dedup
  policy.py               fixed-rule policy engine & tool gateway
  normalizer.py           7-format log/alert normalizer
  connectors.py           AWS & Azure connectors
  onboarding.py           Azure app-registration onboarding & permission checks
  account_scope.py        per-subscription API scoping
  discovery.py            8-domain asset discovery
  knowledge_graph.py      contextual risk & knowledge graph
  netflow.py              network flow monitor & anomaly detection
  identity_paths.py       identity × vulnerability attack paths
  identity_response.py    reversible Entra ID disable/enable handlers
  preventive.py           preventive SOC layer & local host discovery
  winvuln.py              Windows vulnerability scanner
  llm.py                  optional LLM reasoning layer
  agents/
    hub.py                LangGraphOrchestrator hub & alert ingestion
    orchestrator.py       standard Orchestrator fallback
    reactive_graph.py     reactive alert LangGraph
    finding_graph.py      proactive finding LangGraph
    proactive_graph.py    scheduled 4-wave proactive LangGraph
    longlived.py          12 core long-lived agents
    shortlived.py         10 short-lived specialist types
tools/
  send_test_alerts.py     sample alert sender
  test_e2e_azure.py       automated E2E-01..E2E-15 acceptance suite
```
