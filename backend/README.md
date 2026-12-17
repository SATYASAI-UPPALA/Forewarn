# SOC backend

A hub-and-spoke agent service. One orchestrator receives every alert and finding and decides which
agents work on it. Twelve long-lived agents keep memory and run on the orchestrator's schedule;
nine short-lived agent types are created for one job and then end.

## Run it

    python run.py                      # http://127.0.0.1:8787  (live state page at /)
    python tools/send_test_alerts.py   # optional: push labelled test alerts through it

The service needs only the Python standard library (3.10 or later).

## See it in the console

Serve the console (`python -m http.server 4173` in the folder that holds `index.html`), open
`http://localhost:4173`, and choose **Live backend** in the Tenant dropdown. Every page then reads
from this service, refreshed every four seconds, and Approve, Decline and the autonomy switch act on it.
The other two tenants are the scripted demo. The console must be served from an address listed in
`cors_origins` in `config.json`; opening `index.html` as a file will not connect. The console does not
send an access token, so live mode works only while `SOC_API_TOKEN` is unset.

## Send it real alerts

    POST /api/alerts      Content-Type: application/json
    { "source": "Identity provider", "rule": "Impossible travel", "severity": "high",
      "category": "identity", "title": "...", "description": "...",
      "entities": { "user": "...", "host": "...", "ip": "...", "resource": "...", "country": "...", "domain": "..." } }

Only `title` is required. Categories: identity, cloud, workload, endpoint, network, email, data,
deception, infra, other. Point a SIEM webhook, a log forwarder or a script at this endpoint.

## What is real and what is not

| Part | State |
|---|---|
| Orchestrator, all agents, policy engine, case store, audit log, API | Working, tested with alerts over HTTP |
| Threat intelligence | Real: downloads the CISA KEV catalogue and reads EPSS scores from FIRST.org |
| Agent reasoning with Claude | Written, **not yet run**: no credentials were available. Without them agents use fixed rules |
| AWS and Azure connectors (`soc/connectors.py`) | Written, **not yet run against a live account** |
| Response actions | **Dry run only.** Every action is decided, approved and logged, but nothing is changed |

### Turn on Claude reasoning

    pip install anthropic
    ant auth login          # or set ANTHROPIC_API_KEY

Restart the service. Every agent then reasons with the model set in `config.json`
(`llm.model`). Their system prompts are in `soc/prompts.py` (also served at `GET /api/prompts`);
edit the text there and restart to change how an agent reasons. If the model is off or a call
fails, the agent's rule result stands.

Every agent keeps its fixed rules and the model is bounded by them. It can add suspicion, stop a
suppression, raise a severity or withdraw a verification pass. It cannot dismiss what the rules
found, cause a suppression, lower a severity or grant a pass, and it never chooses, approves or
carries out an action: the orchestrator's routing, the policy engine and the tool gateway are
fixed code with no prompt. Alert text is passed to the model as untrusted data and each reply is
limited to a fixed schema.

Cost: with the model on, a suspicious alert leads to several calls (triage, investigators,
containment notes, report). Agents on a schedule call the model only when something is new.

### Connect a cloud account

AWS: `pip install boto3` and provide read-only credentials through the normal chain (a role is best).
Azure: `pip install azure-identity`, then set `azure.enabled` and `azure.subscription_id` in `config.json`.
The Asset and Telemetry Agent then pulls GuardDuty findings and Defender for Cloud alerts every minute.

### Live network traffic

The Network defence page reads `GET /api/network`. Flows reach it in two ways:

- **Azure VNet flow logs.** Create a flow log for each virtual network in Network Watcher and give the service principal the
  "Storage Blob Data Reader" role on the flow-log storage account. The backend finds the storage account from the first enabled
  flow log, or uses `network.flow_log_storage_account` in `config.json` (or `SOC_FLOWLOG_STORAGE`). Azure writes flow logs about
  once a minute and the backend polls every `network.poll_seconds`, so the page runs one to two minutes behind.
- **Pushed flows.** `POST /api/flows` with a list of `{ "ts", "src", "dst", "port", "bytes", "denied" }` (only `src` and `dst` are required).

`soc/netflow.py` raises port sweeps, probes of admin ports, admin services reached from the internet, new lateral paths, beaconing
and egress spikes. Each one is also ingested as a `network` alert (turn off with `network.raise_alerts: false`).

### Make actions live

Register a handler per action in `Gateway.handlers` (`soc/policy.py`) and set `"execute": true`.
Do this one action at a time, starting with the most reversible, after a period in dry run.

## Configuration (`config.json`)

- `critical_assets`: names that always need a person's approval and that the Attack Path Agent treats as targets.
- `decoys`: names of decoy credentials, hosts or buckets. Any alert mentioning one is treated as hostile.
- `allowlist`: `{rule, entity, reason}` exceptions the False Positive Agent suppresses.
- `inventory`: `{asset, vendor, product, cves, internet_facing}` for the Vulnerability and Exposure Agent.
- `hardening`: `{name, action, target, every_hours}` schedule for the Hardening Agent.
- `change_windows`: `{target, start, end, ref}` (Unix seconds) for the Infra Alert Validation Agent.
- `autonomy`, `min_confidence_for_auto`, `max_auto_actions_per_hour`, `max_short_lived`: limits on automation.

Decoys, inventory items and change windows can also be added while running: `POST /api/decoys`,
`/api/inventory`, `/api/change-windows`.

## API

| Method and path | Purpose |
|---|---|
| GET `/api/health` | Status, model, connectors, action mode |
| GET `/api/agents` | Orchestrator, long-lived agents, short-lived types and recent runs |
| GET `/api/knowledge` | Attack patterns the Knowledge Base Agent has learned from closed cases |
| GET `/api/alerts`, `/api/cases`, `/api/cases/{id}`, `/api/findings`, `/api/approvals`, `/api/actions`, `/api/events` | Read state (`?limit=`) |
| POST `/api/alerts` | Ingest one alert or a list |
| POST `/api/approvals/{id}` | `{"decision": "approve" or "decline", "by": "name"}` |
| POST `/api/cases/{id}/close` | A person closes a case: `{"verdict": "true_positive" / "benign" / "false_positive"}` |
| POST `/api/autonomy` | `{"enabled": false}` pauses all automatic actions |

## Security notes

- Binds to `127.0.0.1`. Before changing `bind`, set `SOC_API_TOKEN`; writes then need `Authorization: Bearer <token>`. Reads are not authenticated, so put it behind your own gateway.
- The policy engine (`soc/policy.py`) is fixed rules. Unknown actions are denied; some actions always need a person.
- State is in `data/soc.db` (SQLite). Delete that file to start clean.

## Layout

    run.py                  entry point
    config.json             settings
    soc/orchestrator.py     the hub: intake, routing, playbooks, cases, approvals, scheduler
    soc/agents/longlived.py the twelve long-lived agents
    soc/agents/shortlived.py the nine short-lived agent types
    soc/agents/base.py      agent base classes
    soc/policy.py           policy engine and tool gateway
    soc/llm.py              Claude reasoning layer
    soc/connectors.py       AWS and Azure connectors
    soc/store.py            SQLite store and agent memory
    soc/api.py              HTTP API
    soc/live.html           live state page
    tools/send_test_alerts.py  test alerts
