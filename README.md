# Humanbound SIEM Integrations

Official SIEM integrations for the [Humanbound](https://humanbound.ai) AI-agent security platform. Humanbound runs continuous adversarial pen-tests against AI agents, tracks a security posture grade over time, detects regressions and behavioural drift, maps findings to OWASP LLM / MITRE ATLAS / NIST AI RMF / EU AI Act, and (via hb-scan) discovers shadow AI on endpoints. These integrations stream that signal into a customer's own SIEM as dashboards, incidents, hunting content, and response automation.

**Positioning:** *we test what Defender defends, and see what it can't* — the offensive-assurance and shadow-AI layer that complements runtime guardrails and cloud AI-SPM, not a competitor to them.

## Integrations

| Integration | Status | Location |
|-------------|--------|----------|
| **Microsoft Sentinel** | ✅ Available | [`sentinel/`](sentinel/) |
| Splunk | 🔜 Planned | — |
| Google Chronicle (SecOps) | 🔜 Planned | — |

Each integration is self-contained under its own top-level folder. The transform logic in each is written to be cloud-agnostic, so a future shared `core/` can be factored out once the second integration lands — not before.

## Microsoft Sentinel (`sentinel/`)

A deployable, Content-Hub-ready solution: an Azure Function webhook receiver → Logs Ingestion API → Data Collection Rule → `AISecurityEvents_CL`, plus a branded CISO portal dashboard, entity-mapped analytic rules, hunting queries, and a retest playbook. Two sources through one connector — the Humanbound platform and the hb-scan endpoint-discovery feed.

The whole integration deploys with one command from the Humanbound CLI:

```bash
hb siem install azure
```

See [`sentinel/README.md`](sentinel/README.md) for what deploys and how.

## Repository layout

```
humanbound-siem-integration/
├── README.md            # this file
└── sentinel/            # Microsoft Sentinel integration
    ├── connector/       # Azure Function: webhook receivers + cloud-agnostic transform
    ├── infrastructure/  # Bicep: Log Analytics, DCR, Key Vault, Function App, playbook
    ├── sentinel-content/# CISO dashboard, analytic rules, hunting queries
    └── README.md
```
