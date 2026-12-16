"""Azure Event Hubs -> Forewarn SOC Forwarder (Azure Functions v2 Python model).

Connect Entra ID Diagnostic Settings, Azure Activity Logs, and Defender for Cloud
exports to an Azure Event Hub, then deploy this function to forward high-signal
events to Forewarn in real time.

App Settings:
  EVENTHUB_CONNECTION  Event Hub connection string
  EVENTHUB_NAME        Event Hub name (e.g. forewarn-logs)
  FOREWARN_URL         e.g. https://soc.example.internal/api/logs/ingest
  FOREWARN_API_TOKEN   optional Bearer token (matches SOC_API_TOKEN)
"""
import json
import os
import urllib.request
import azure.functions as func

app = func.FunctionApp()

FOREWARN_URL = os.environ.get('FOREWARN_URL', 'http://127.0.0.1:8787/api/logs/ingest')
FOREWARN_TOKEN = os.environ.get('FOREWARN_API_TOKEN', '')


def _keep(ev):
    op = str(ev.get('operationName') or '').lower()
    risk = str(ev.get('riskLevelDuringSignIn') or (ev.get('properties') or {}).get('riskLevel') or '').lower()
    if risk in ('medium', 'high'):
        return True
    if (ev.get('properties') or {}).get('alertDisplayName'):
        return True
    if ev.get('resultType') and str(ev.get('resultType')) != '0':
        return True
    return any(k in op for k in ('role', 'policy', 'secret', 'keyvault', 'delete', 'security', 'consent', 'admin'))


@app.event_hub_message_trigger(arg_name='events', event_hub_name='%EVENTHUB_NAME%', connection='EVENTHUB_CONNECTION', cardinality='many')
def forward_to_forewarn(events: list[func.EventHubEvent]):
    batch = []
    for ev in events:
        payload = json.loads(ev.get_body().decode('utf-8'))
        records = payload.get('records', [payload]) if isinstance(payload, dict) else [payload]
        for r in records:
            if isinstance(r, dict) and _keep(r):
                batch.append(r)
    if not batch:
        return
    headers = {'Content-Type': 'application/json'}
    if FOREWARN_TOKEN:
        headers['Authorization'] = f'Bearer {FOREWARN_TOKEN}'
    for i in range(0, len(batch), 250):
        req = urllib.request.Request(FOREWARN_URL, json.dumps(batch[i:i + 250]).encode('utf-8'), headers)
        urllib.request.urlopen(req, timeout=15).read()
