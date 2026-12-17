# End-to-End Hybrid Azure Autonomous Cybersecurity Blueprint

**Architecture Choices (Selected)**
1. **Deployment Model**: **Hybrid** — Forewarn LangGraph + SqliteSaver Control Plane connected to live **Microsoft Azure** REST APIs, Defender for Cloud, Azure Activity Logs, Entra ID RBAC, Azure AI Foundry / Cognitive Services, and optional Log Forwarders (`forwarders/`).
2. **Knowledge Graph Technology**: **Hybrid Graph Architecture** — Azure Resource Graph / ARM + Microsoft Defender Assessments + Behavioral Telemetry fused into Forewarn's central Security Knowledge Graph (`backend/soc/knowledge_graph.py`).
3. **Autonomous Prevention Model**: **3-Level Tiered Autonomy** (`backend/soc/policy.py`) — Deterministic policy code separating *Intelligence* -> *Decision* -> *Execution*:
   - **Level 1 (Low Risk — Pre-Approved Autonomous)**: Reversible virtual patches (`apply_virtual_patch`), public storage policy lock (`restore_bucket_policy`), exposed NSG port close (`close_port`).
   - **Level 2 (Medium Risk — Conditional Autonomous)**: `block_ip`, `block_domain`, `revoke_sessions`, `disable_access_key`, `isolate_host`, `quarantine_email`, `rotate_credentials` (runs autonomously only when `confidence >= min_confidence_for_auto`, non-critical target, and under `max_auto_actions_per_hour`).
   - **Level 3 (High Impact — Mandatory Human Approval / HITL)**: `reset_password`, `disable_account`, `rebuild_host`, `apply_patch`, `remove_role`, `suppress_rule`, `cmdb_reconcile`.

---

## 1. 4-Plane Deployment Architecture

```mermaid
flowchart LR
  subgraph P1["Plane 1 — Cloud Visibility"]
    AZ["Azure ARM / Resource Graph"]
    DEF["Defender for Cloud + Secure Score"]
    ACT["Azure Activity Logs & Entra RBAC"]
    FWD["Edge Forwarders (Event Hubs / Vector / Fluent Bit)"]
  end

  subgraph P2["Plane 2 — Security Intelligence & Knowledge Graph"]
    NORM["Multi-Cloud Log Normalizer (normalizer.py)"]
    DISC["8-Domain AI Asset Discovery (discovery.py)"]
    KG["Hybrid Security Knowledge Graph (knowledge_graph.py)"]
    RISK["Contextual Risk Model R = f(V,E,P,B,I,C)"]
  end

  subgraph P3["Plane 3 — Agentic Reasoning (LangGraph + SqliteSaver)"]
    ORCH["LangGraph Hub (hub.py)"]
    PRO["Proactive Wave Graph (proactive_graph.py)"]
    REACT["Reactive + Zero-Day Sub-Agent Graph (reactive_graph.py)"]
    FND["Finding Validation Graph (finding_graph.py)"]
  end

  subgraph P4["Plane 4 — Deterministic Enforcement & Governance"]
    POL["3-Level Tiered Policy Engine (policy.py)"]
    HITL["HITL Approval Queue"]
    GW["Tool Gateway (Dry-Run / Scoped Live Handlers)"]
    AUD["Audit Store & Continuous KB Learning"]
  end

  AZ --> DISC
  DEF --> DISC
  ACT --> NORM
  FWD --> NORM
  DISC --> KG
  NORM --> ORCH
  KG --> RISK
  RISK --> ORCH
  KG --> PRO
  KG --> REACT
  ORCH --> POL
  POL -->|"Level 1 / 2"| GW
  POL -->|"Level 3"| HITL
  HITL -->|Approved| GW
  GW --> AUD
  AUD --> KG
```

---

## 2. Agent-by-Agent Functional Mapping (9 Architectural Roles → Forewarn Modules)

| Architectural Agent | Forewarn Implementation | Mode / Lifecycle | Core Inputs & Outputs |
| --- | --- | --- | --- |
| **1. Asset Discovery Agent** | `AssetTelemetryAgent` ([longlived.py](file:///C:/Users/satyasai.uppala/Desktop/HotHouse-main/backend/soc/agents/longlived.py)) + [discovery.py](file:///C:/Users/satyasai.uppala/Desktop/HotHouse-main/backend/soc/discovery.py) | Proactive, continuous | Enumerates 8 hybrid domains (`IT`, `Cloud/SaaS`, `EASM`, `Identities`, `OT/IoT`, `AI`, `Data`, `Code/SBOM`), infers owners, flags shadow/orphan drift, queues HITL CMDB approvals |
| **2. Vulnerability Intelligence Agent** | `VulnExposureAgent` ([longlived.py](file:///C:/Users/satyasai.uppala/Desktop/HotHouse-main/backend/soc/agents/longlived.py)) + `ExposureValidationAgent` ([shortlived.py](file:///C:/Users/satyasai.uppala/Desktop/HotHouse-main/backend/soc/agents/shortlived.py)) | Proactive + per-finding | Ingests Defender Assessments, NSGs, AI Foundry `publicNetworkAccess`/`disableLocalAuth`, Storage posture & CVEs; scores with `R = f(V,E,P,B,I,C)` |
| **3. Behavioural Attack Intelligence Agent** | `IdentityBehaviourAgent` ([longlived.py](file:///C:/Users/satyasai.uppala/Desktop/HotHouse-main/backend/soc/agents/longlived.py)) + Runtime/Network Specialists ([shortlived.py](file:///C:/Users/satyasai.uppala/Desktop/HotHouse-main/backend/soc/agents/shortlived.py)) | Proactive + reactive | Tracks 30-day identity/host baselines, detects impossible travel, anomalous Azure Activity RBAC mutations, and zero-CVE runtime shell anomalies |
| **4. Knowledge Graph Intelligence Agent** | [knowledge_graph.py](file:///C:/Users/satyasai.uppala/Desktop/HotHouse-main/backend/soc/knowledge_graph.py) + [KnowledgeGraphViz.js](file:///C:/Users/satyasai.uppala/Desktop/HotHouse-main/frontend/components/KnowledgeGraphViz.js) | Continuous graph sync | Builds connected Asset/Identity/Vulnerability/MITRE Technique/Case/Crown-Jewel graph; exposes `query_entity_context()` to all agents |
| **5. Attack Path Prediction Agent** | `AttackPathAgent` ([longlived.py](file:///C:/Users/satyasai.uppala/Desktop/HotHouse-main/backend/soc/agents/longlived.py)) + [AttackPathsView.js](file:///C:/Users/satyasai.uppala/Desktop/HotHouse-main/frontend/views/AttackPathsView.js) | Proactive | Computes shortest multi-hop paths from exposed edges/findings/actors to Crown Jewels & ranks single choke points |
| **6. Predictive Attack Prevention & Response Agent** | `HardeningAgent` + `ZeroDayMitigationAgent` + `ContainmentAgent` + `PatchPlannerAgent` | Tiered autonomous (Level 1–3) | Enforces reversible Level 1/2 virtual patches, NSG/storage fixes, and queues Level 3 HITL rebuilds/patches |
| **7. Threat Intelligence Agent** | `ThreatIntelAgent` ([longlived.py](file:///C:/Users/satyasai.uppala/Desktop/HotHouse-main/backend/soc/agents/longlived.py)) | Scheduled 6h | Syncs CISA KEV catalog, FIRST EPSS scores, and MITRE ATT&CK rules into Knowledge Graph & findings |
| **8. Security Validation Agent** | `VerificationAgent` ([shortlived.py](file:///C:/Users/satyasai.uppala/Desktop/HotHouse-main/backend/soc/agents/shortlived.py)) | Independent post-action | Verifies containment held, triggers Knowledge Graph path recalculation (`E2E-12`), and detects regressions |
| **9. Governance & Audit Agent** | `Policy` + `Gateway` ([policy.py](file:///C:/Users/satyasai.uppala/Desktop/HotHouse-main/backend/soc/policy.py)) + `KnowledgeBaseAgent` + `FalsePositiveAgent` | Deterministic + audit | Logs every decision, confidence, approval, denial, dry-run/live execution, and KB lesson |

---

## 3. Contextual Risk Scoring & Canonical Knowledge Graph Schema

### Contextual Risk Model (`R = f(V, E, P, B, I, C)`)
Implemented in `compute_contextual_risk()` inside [knowledge_graph.py](file:///C:/Users/satyasai.uppala/Desktop/HotHouse-main/backend/soc/knowledge_graph.py):

$$R = \text{clamp}_{1..100}\Big((0.24V + 0.22E + 0.18P + 0.16B + 0.20I) \times (1 - 0.35C) \times 100\Big)$$

- **Why it beats raw CVSS**: A critical vulnerability on an isolated test host (`V=0.95, E=0.1, P=0.1, B=0.0, I=0.2, C=0.7` → `R = 23.3 Low`) ranks well below a moderate weakness on an exposed production datastore/AI endpoint (`V=0.65, E=0.95, P=0.85, B=0.2, I=0.95, C=0.2` → `R = 68.8 High`).

### Knowledge Graph Canonical Relationships
Every edge carries `rel`, `canonical_rel`, `provenance`, `confidence`, and `ts`:
- `IDENTITY_HAS_ACCESS_TO_ASSET` (`acts_on`)
- `ASSET_CONNECTED_TO_ASSET` (`deployed_on`, `monitored_by`)
- `ASSET_EXPOSED_TO_INTERNET` (`exposes`)
- `TECHNIQUE_TARGETS_ASSET_TYPE` (`technique` linking MITRE ATT&CK `T1021.001`, `T1530`, `T1190`, `T1078.004`, `T1059.004`)
- `CONTROL_BREAKS_ATTACK_PATH` (`guards`)
- `EVENT_OBSERVED_ON_ASSET` (`monitors`, `impacts`)

---

## 4. Azure Integration Contracts & Scoped Least-Privilege Access

- **Active Endpoints Read (Read-Only Service Principal `Reader` + `Security Reader`)**:
  - Subscription Inventory: `GET /subscriptions/{sub}/resources?api-version=2021-04-01`
  - Defender Secure Score: `GET /subscriptions/{sub}/providers/Microsoft.Security/secureScores?api-version=2020-01-01`
  - Defender Assessments: `GET /subscriptions/{sub}/providers/Microsoft.Security/assessments?api-version=2021-06-01`
  - Defender Alerts: `GET /subscriptions/{sub}/providers/Microsoft.Security/alerts?api-version=2022-01-01`
  - Activity Logs (14d): `GET /subscriptions/{sub}/providers/microsoft.insights/eventtypes/management/values?api-version=2015-04-01`
  - Entra RBAC Assignments: `GET /subscriptions/{sub}/providers/Microsoft.Authorization/roleAssignments?api-version=2022-04-01`
  - NSGs, Storage Accounts, Cognitive/Foundry AI Services: ARM REST endpoints in [connectors.py](file:///C:/Users/satyasai.uppala/Desktop/HotHouse-main/backend/soc/connectors.py)
- **Real-Time Log Forwarder**: `forwarders/azure-function/function_app.py` pushes Entra ID, Activity, and Defender Event Hub batches into `POST /api/logs/ingest`.
- **Execution Isolation**: The intelligence & graph engine holds **zero write roles**; live write actions require explicit registration of scoped remediation handlers in `Gateway.handlers` and `"execute": true` in `backend/config.json`.

---

## 5. Automated E2E Acceptance Suite (`backend/tools/test_e2e_azure.py`)

Run anytime with zero impact on live databases:

```bash
python backend/tools/test_e2e_azure.py
```

Covers all **15 acceptance criteria** (`E2E-01` new Azure resource discovery, `E2E-02` VM CVE link, `E2E-03` RBAC risk, `E2E-04` public storage + `R(V,E,P,B,I,C)`, `E2E-05` abnormal sign-in, `E2E-06` unusual network flow, `E2E-07` attack path generation, `E2E-08` MITRE technique enrichment, `E2E-09` critical asset priority, `E2E-10` tiered policy approval, `E2E-11` authorized execution audit, `E2E-12` post-remediation KG recalculation, `E2E-13` unauthorized action blocked, `E2E-14` low-confidence/FP safety guard, `E2E-15` infra change updates inventory & KG).
