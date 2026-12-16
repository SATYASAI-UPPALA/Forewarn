# Forewarn Hybrid Log Forwarders

Forewarn recommends a **hybrid telemetry architecture**:
1. **Push via Log Forwarders (`POST /api/logs/ingest`)** for real-time CloudTrail, Entra ID, GCP Audit, GitHub Audit, Falco runtime, and SIEM webhooks (edge-filtered and batched).
2. **Pull via Cloud Connectors (`backend/soc/connectors.py`)** for periodic posture checks (open security groups, GuardDuty/Defender snapshots) and on-demand case investigation lookups.

## Included Pipelines

| Pipeline | Path | Best For |
|---|---|---|
| **AWS EventBridge + S3 Lambda** | `aws-lambda/forwarder.py`, `aws-lambda/eventbridge-pattern.json` | Real-time AWS GuardDuty, Security Hub, and filtered CloudTrail API events |
| **Azure Event Hubs Function** | `azure-function/function_app.py` | Entra ID sign-in/audit risk, Azure Activity Logs, and Defender exports |
| **Vector** | `vector/vector.yaml` | Multi-source aggregation, VRL edge filtering, disk-buffered retries |
| **Fluent Bit** | `fluent-bit/fluent-bit.conf` | Lightweight Kubernetes / Linux host log tailing |

## Falcosidekick (Kubernetes Runtime)
Point Falcosidekick's built-in webhook output directly at Forewarn:
```yaml
webhook:
  address: "http://127.0.0.1:8787/api/logs/ingest"
  customheaders:
    Authorization: "Bearer <SOC_API_TOKEN>"
```
