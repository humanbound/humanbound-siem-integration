// Log Analytics Workspace + AISecurityEvents_CL custom table

param location string
param workspaceName string
param retentionDays int

resource workspace 'Microsoft.OperationalInsights/workspaces@2023-09-01' = {
  name: workspaceName
  location: location
  properties: {
    sku: {
      name: 'PerGB2018'
    }
    retentionInDays: retentionDays
  }
}

resource customTable 'Microsoft.OperationalInsights/workspaces/tables@2022-10-01' = {
  parent: workspace
  name: 'AISecurityEvents_CL'
  properties: {
    schema: {
      name: 'AISecurityEvents_CL'
      columns: [
        { name: 'TimeGenerated', type: 'datetime', description: 'Event timestamp' }
        { name: 'EventType', type: 'string', description: 'Event type identifier' }
        { name: 'Source', type: 'string', description: 'Event source: platform | hbscan' }
        { name: 'OrganisationId', type: 'string', description: 'Organisation UUID' }
        { name: 'ProjectId', type: 'string', description: 'Project UUID' }
        { name: 'Severity', type: 'string', description: 'Event severity: critical, high, medium, low, info' }
        { name: 'Title', type: 'string', description: 'Human-readable event title' }
        { name: 'Description', type: 'string', description: 'Event description for ticketing' }
        { name: 'Category', type: 'string', description: 'Finding category' }
        { name: 'ThreatClass', type: 'string', description: 'Unified threat-class key (crosswalk source)' }
        { name: 'OwaspId', type: 'string', description: 'OWASP LLM Top 10 id (LLM01..LLM10), derived' }
        { name: 'OwaspCategory', type: 'string', description: 'OWASP LLM Top 10 label, derived' }
        { name: 'AtlasTechnique', type: 'string', description: 'MITRE ATLAS technique id, derived' }
        { name: 'NistFunction', type: 'string', description: 'NIST AI RMF function, derived' }
        { name: 'EuAiActTier', type: 'string', description: 'EU AI Act risk tier, derived' }
        { name: 'FindingId', type: 'string', description: 'Finding UUID (finding events only)' }
        { name: 'FindingStatus', type: 'string', description: 'Finding status: open, regressed, fixed, stale' }
        { name: 'OldGrade', type: 'string', description: 'Previous posture grade (grade_changed only)' }
        { name: 'NewGrade', type: 'string', description: 'New posture grade (grade_changed only)' }
        { name: 'PostureScore', type: 'real', description: 'Posture score 0-100' }
        { name: 'DriftMagnitude', type: 'real', description: 'Drift magnitude 0.0-1.0' }
        { name: 'CampaignPhase', type: 'string', description: 'ASCAM campaign phase/activity' }
        { name: 'BeforeScore', type: 'real', description: 'Posture score before campaign' }
        { name: 'AfterScore', type: 'real', description: 'Posture score after campaign' }
        { name: 'OldPhase', type: 'string', description: 'Previous ASCAM phase' }
        { name: 'NewPhase', type: 'string', description: 'New ASCAM phase' }
        { name: 'OccurrenceCount', type: 'int', description: 'Finding occurrence count' }
        { name: 'AgentResourceId', type: 'string', description: 'Agent/resource id (best-effort entity)' }
        { name: 'Account', type: 'string', description: 'Account/user (hb-scan events)' }
        { name: 'Host', type: 'string', description: 'Host/device (hb-scan events)' }
        { name: 'EvidenceSummary', type: 'string', description: 'Short evidence summary (always present)' }
        { name: 'EvidenceFull', type: 'string', description: 'Full transcript (tiered by evidenceIngestion)' }
        { name: 'EvidenceUrl', type: 'string', description: 'Deep link to the finding in Humanbound' }
        { name: 'AssetName', type: 'string', description: 'Discovered AI asset name (hb-scan)' }
        { name: 'AssetKind', type: 'string', description: 'AI asset kind (hb-scan)' }
        { name: 'Sanctioned', type: 'boolean', description: 'Whether the AI asset is sanctioned (hb-scan)' }
        { name: 'EndpointCount', type: 'int', description: 'Endpoints the asset appears on (hb-scan)' }
        { name: 'Discovered', type: 'int', description: 'AI assets discovered (coverage)' }
        { name: 'Tested', type: 'int', description: 'AI assets tested/monitored (coverage)' }
        { name: 'RawPayload', type: 'dynamic', description: 'Full event data as JSON' }
      ]
    }
    retentionInDays: retentionDays
    totalRetentionInDays: retentionDays
  }
}

output workspaceId string = workspace.id
output workspaceResourceId string = workspace.id
output workspaceCustomerId string = workspace.properties.customerId
