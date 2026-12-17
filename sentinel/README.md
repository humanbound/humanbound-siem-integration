# Humanbound Sentinel Connector

Microsoft Sentinel integration for the Humanbound AI Security platform. It streams AI-security events from Humanbound into a customer's own Sentinel workspace and ships a branded CISO dashboard, entity-mapped analytic rules, and hunting queries out of the box. All data stays in the customer's Azure subscription.

## What gets deployed

| Component | Description |
|-----------|-------------|
| **Log Analytics Workspace** | `AISecurityEvents_CL` custom table for AI-security events |
| **Data Collection Endpoint + Rule** | Logs Ingestion API pipeline |
| **Microsoft Sentinel** | Enabled on the workspace |
| **CISO Dashboard** | Azure portal dashboard (`Microsoft.Portal/dashboards`): posture headline, AI-firewall decisions, pen-test findings, and shadow-AI coverage |
| **6 Analytic Rules** | Incidents for critical findings, regressions, posture drops, drift, new shadow-AI services, and automatically loosened guardrail policies — all entity-mapped |
| **8 Hunting Queries** | OWASP categories, regressions, posture, drift, campaigns, time-to-remediation, shadow-AI inventory, framework coverage |
| **Key Vault** | Holds the webhook HMAC secret and the Humanbound API key (managed-identity access) |
| **Connector Function App** | Azure Function: HMAC-signed platform webhooks + gzip hb-scan reports → Logs Ingestion API |
| **Retest Playbook** *(optional)* | Logic App: critical incident → retest → write verdict → auto-close if verified |

## Install

The connector is deployed by the Humanbound CLI, which stands up the stack, wires the platform webhook to the connector URL, and verifies the pipe end-to-end:

```bash
pip install humanbound
hb siem install azure
```

`hb siem verify azure` re-checks an existing install and `hb siem uninstall azure` removes only the resources the install created.

The CLI compiles and deploys the Bicep in [`infrastructure/`](infrastructure/) and the content in [`sentinel-content/`](sentinel-content/); this repository is the source of truth for both. To deploy the infrastructure directly:

```bash
az deployment group create \
  --resource-group <rg> \
  --template-file infrastructure/main.bicep \
  --parameters workspaceName=<workspace> location=<region>
```

## Architecture

```
Humanbound Platform                    Customer's Azure
┌──────────────────┐                  ┌──────────────────────────────┐
│  event_bus.emit() │                  │                              │
│        │          │                  │  ┌────────────────────────┐  │
│        ▼          │                  │  │ Azure Function         │  │
│  webhook events   │   HMAC-signed    │  │ (webhook receiver)     │  │
│  (audit table)    │   POST ──────►   │  │   - verify HMAC        │  │
│        │          │                  │  │   - transform payload  │  │
│        ▼          │                  │  │   - push to LA via     │  │
│  webhook          │                  │  │     Logs Ingestion API │  │
│  dispatcher       │                  │  └──────────┬─────────────┘  │
│                   │                  │             │                 │
└──────────────────┘                  │             ▼                 │
                                       │  ┌────────────────────────┐  │
                                       │  │ Log Analytics Workspace │  │
                                       │  │ AISecurityEvents_CL     │  │
                                       │  └──────────┬─────────────┘  │
                                       │             │                 │
                                       │     ┌───────┴────────┐        │
                                       │     ▼                ▼        │
                                       │  CISO           Analytic      │
                                       │  Dashboard      Rules         │
                                       │                 (→ Incidents) │
                                       └──────────────────────────────┘
```

Events are delivered over HMAC-SHA256-signed webhooks. The hb-scan endpoint-discovery feed arrives at the same function as a gzip report. A benign synthetic `connector.healthcheck` event is used to verify the pipe end-to-end; the analytic rules and the dashboard exclude it.

## Event types

| Event | Description |
|-------|-------------|
| `finding.created` | New vulnerability discovered in an AI agent |
| `finding.regressed` | Previously fixed vulnerability reappeared |
| `posture.grade_changed` | Security grade changed (A/B/C/D/F) |
| `drift.detected` | Behavioural drift in agent responses |
| `campaign.completed` | Testing campaign finished |
| `ascam.phase_changed` | Continuous-monitoring lifecycle transition |
| `firewall.verdict` | Firewall decision on live agent traffic (pass, block or review) |
| `policy.applied` | Policy revision applied automatically |
| `policy.reverted` | Automatically applied policy revision reverted by a user |
| `shadowai.found` | Unsanctioned AI service discovered by hb-scan |

## Analytic rules

| Rule | Trigger | Severity | Frequency |
|------|---------|----------|-----------|
| Critical Finding | New critical-severity finding | High | 5 min |
| Finding Regressed | Previously fixed finding reappeared | High | 15 min |
| Posture Grade Drop | Security grade degraded | Medium | 1 hour |
| Drift Detected | Behavioural drift in an agent | Medium | 1 hour |
| New Shadow-AI Service | New unsanctioned AI service discovered | Medium | 1 hour |
| Guardrail Policy Loosened | Automatic policy revision with fewer restricted or more permitted intents | Medium | 1 hour |

## File structure

```
sentinel/
├── README.md
├── .env.template                       # Connector local-dev credential template
│
├── infrastructure/
│   ├── main.bicep                      # Orchestrator
│   ├── modules/
│   │   ├── log-analytics.bicep         # Workspace + custom table
│   │   ├── data-collection.bicep       # DCE + DCR
│   │   ├── sentinel.bicep              # Enable Sentinel
│   │   ├── sentinel-content.bicep      # Dashboard + rules + queries
│   │   ├── connector-function.bicep    # Webhook receiver function
│   │   ├── key-vault.bicep             # Secret + API-key store
│   │   └── retest-playbook.bicep       # Retest Logic App
│   └── parameters/
│       └── example.bicepparam          # Example parameters
│
├── sentinel-content/
│   ├── dashboard.json                  # CISO portal dashboard
│   ├── analytic-rules/                 # 6 scheduled query rules
│   └── hunting-queries/                # 8 KQL queries
│
└── connector/
    ├── function_app.py                 # Azure Function webhook receiver
    ├── ingest.py                       # Logs Ingestion API client
    ├── transform.py                    # Platform event transformation
    ├── hbscan_transform.py             # hb-scan report transformation
    ├── frameworks.py                   # OWASP/ATLAS/NIST/EU-AI-Act crosswalk
    ├── registration.py                 # Webhook registration client
    ├── requirements.txt                # Function dependencies
    └── host.json                       # Azure Functions config
```
