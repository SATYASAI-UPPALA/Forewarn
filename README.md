# Forewarn: autonomous, predictive SOC

A hub-and-spoke multi-agent security operations centre: one orchestrator, eleven long-lived agents
with memory, and nine short-lived agent types created per job. A fixed-rule policy engine decides
what may be done, and every response action is a dry run until a handler is registered.

- `index.html`: the console (single file). It has two scripted demo tenants and a **Live backend**
  option that reads from the running service.
- `backend/`: the service (Python standard library; Claude reasoning is optional). See
  [backend/README.md](backend/README.md) for what is working, what is untested, and how to configure it.

## Run it

    python backend/run.py            # backend on http://127.0.0.1:8787
    python -m http.server 4173       # console on http://localhost:4173

Open the console, enter it, and choose **Live backend** in the Tenant dropdown. To see the agents
work, send the labelled test alerts:

    python backend/tools/send_test_alerts.py

## State of the project

Working and tested with test alerts: the orchestrator, all agents in rule mode, the policy engine,
approvals, the audit log, the API and the console's live mode. Written but not yet run against the
real thing: Claude reasoning (needs credentials) and the AWS and Azure connectors (need an account).
The names "Forewarn", "Meridian Bank" and "Asteria Retail" are placeholders.
