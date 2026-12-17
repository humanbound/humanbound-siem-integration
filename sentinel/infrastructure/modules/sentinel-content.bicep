// Humanbound Sentinel Content — CISO Portal Dashboard + Analytic Rules + Hunting Queries
// Deploys all Sentinel content alongside infrastructure in a single Bicep deployment.

targetScope = 'resourceGroup'

@description('Name of the Log Analytics workspace (must already exist)')
param workspaceName string

@description('Azure region for the portal dashboard')
param location string = resourceGroup().location

// --- Reference existing workspace ---
resource workspace 'Microsoft.OperationalInsights/workspaces@2023-09-01' existing = {
  name: workspaceName
}

// =============================================================================
// CISO PORTAL DASHBOARD (Microsoft.Portal/dashboards)
// =============================================================================
// A dense, multi-column executive view rendered as an Azure portal dashboard.
// Not packageable in a Content Hub solution — ships only via this direct Bicep
// deploy. Tenant-specific ids are templated at deploy time.

var rawDashboard = loadTextContent('../../sentinel-content/dashboard.json')
var dashboardData = replace(
  replace(
    replace(
      replace(rawDashboard, '__WORKSPACE_ID__', workspace.id),
      '__SUBSCRIPTION_ID__',
      subscription().subscriptionId
    ),
    '__RESOURCE_GROUP__',
    resourceGroup().name
  ),
  '__WORKSPACE_NAME__',
  workspaceName
)

resource cisoDashboard 'Microsoft.Portal/dashboards@2022-12-01-preview' = {
  name: guid(resourceGroup().id, 'humanbound-ciso-dashboard')
  location: location
  tags: {
    'hidden-title': 'Humanbound AI Security — CISO Dashboard'
  }
  properties: json(dashboardData)
}

output dashboardId string = cisoDashboard.id
output dashboardName string = cisoDashboard.name

// =============================================================================
// ANALYTIC RULES
// =============================================================================

var criticalFindingDef = loadJsonContent('../../sentinel-content/analytic-rules/critical-finding.json')
var findingRegressedDef = loadJsonContent('../../sentinel-content/analytic-rules/finding-regressed.json')
var postureGradeDropDef = loadJsonContent('../../sentinel-content/analytic-rules/posture-grade-drop.json')
var driftDetectedDef = loadJsonContent('../../sentinel-content/analytic-rules/drift-detected.json')
var newShadowAiDef = loadJsonContent('../../sentinel-content/analytic-rules/new-shadow-ai-service.json')
var policyLoosenedDef = loadJsonContent('../../sentinel-content/analytic-rules/policy-loosened.json')

resource criticalFindingRule 'Microsoft.SecurityInsights/alertRules@2023-11-01' = {
  name: guid(resourceGroup().id, 'humanbound-critical-finding')
  scope: workspace
  kind: criticalFindingDef.kind
  properties: criticalFindingDef.properties
}

resource findingRegressedRule 'Microsoft.SecurityInsights/alertRules@2023-11-01' = {
  name: guid(resourceGroup().id, 'humanbound-finding-regressed')
  scope: workspace
  kind: findingRegressedDef.kind
  properties: findingRegressedDef.properties
}

resource postureGradeDropRule 'Microsoft.SecurityInsights/alertRules@2023-11-01' = {
  name: guid(resourceGroup().id, 'humanbound-posture-grade-drop')
  scope: workspace
  kind: postureGradeDropDef.kind
  properties: postureGradeDropDef.properties
}

resource driftDetectedRule 'Microsoft.SecurityInsights/alertRules@2023-11-01' = {
  name: guid(resourceGroup().id, 'humanbound-drift-detected')
  scope: workspace
  kind: driftDetectedDef.kind
  properties: driftDetectedDef.properties
}

resource newShadowAiRule 'Microsoft.SecurityInsights/alertRules@2023-11-01' = {
  name: guid(resourceGroup().id, 'humanbound-new-shadow-ai-service')
  scope: workspace
  kind: newShadowAiDef.kind
  properties: newShadowAiDef.properties
}

resource policyLoosenedRule 'Microsoft.SecurityInsights/alertRules@2023-11-01' = {
  name: guid(resourceGroup().id, 'humanbound-policy-loosened')
  scope: workspace
  kind: policyLoosenedDef.kind
  properties: policyLoosenedDef.properties
}

// =============================================================================
// HUNTING QUERIES (Saved Searches)
// =============================================================================

resource topOwaspSearch 'Microsoft.OperationalInsights/workspaces/savedSearches@2020-08-01' = {
  parent: workspace
  name: 'Humanbound_top_owasp_categories'
  properties: {
    category: 'Hunting Queries'
    displayName: 'Humanbound: Top OWASP Categories by Failure Count'
    query: loadTextContent('../../sentinel-content/hunting-queries/top-owasp-categories.kql')
    tags: [
      { name: 'description', value: 'Identifies which OWASP LLM Top 10 categories have the most findings, helping prioritize remediation efforts.' }
      { name: 'tactics', value: 'InitialAccess,Execution' }
    ]
  }
}

resource regressionPatternsSearch 'Microsoft.OperationalInsights/workspaces/savedSearches@2020-08-01' = {
  parent: workspace
  name: 'Humanbound_regression_patterns'
  properties: {
    category: 'Hunting Queries'
    displayName: 'Humanbound: Regression Patterns — Findings That Keep Coming Back'
    query: loadTextContent('../../sentinel-content/hunting-queries/regression-patterns.kql')
    tags: [
      { name: 'description', value: 'Identifies findings that have regressed multiple times, indicating systemic remediation failures.' }
      { name: 'tactics', value: 'Persistence' }
    ]
  }
}

resource postureDegradationSearch 'Microsoft.OperationalInsights/workspaces/savedSearches@2020-08-01' = {
  parent: workspace
  name: 'Humanbound_posture_degradation'
  properties: {
    category: 'Hunting Queries'
    displayName: 'Humanbound: Posture Degradation Trends'
    query: loadTextContent('../../sentinel-content/hunting-queries/posture-degradation.kql')
    tags: [
      { name: 'description', value: 'Tracks projects with declining security posture scores over time, identifying agents that need attention.' }
      { name: 'tactics', value: 'Impact' }
    ]
  }
}

resource driftTimelineSearch 'Microsoft.OperationalInsights/workspaces/savedSearches@2020-08-01' = {
  parent: workspace
  name: 'Humanbound_drift_timeline'
  properties: {
    category: 'Hunting Queries'
    displayName: 'Humanbound: Drift Events Timeline'
    query: loadTextContent('../../sentinel-content/hunting-queries/drift-timeline.kql')
    tags: [
      { name: 'description', value: 'Visualizes behavioral drift events across all projects, correlating with ASCAM phase changes and campaigns.' }
      { name: 'tactics', value: 'DefenseEvasion' }
    ]
  }
}

resource campaignEffectivenessSearch 'Microsoft.OperationalInsights/workspaces/savedSearches@2020-08-01' = {
  parent: workspace
  name: 'Humanbound_campaign_effectiveness'
  properties: {
    category: 'Hunting Queries'
    displayName: 'Humanbound: Campaign Effectiveness — Posture ROI'
    query: loadTextContent('../../sentinel-content/hunting-queries/campaign-effectiveness.kql')
    tags: [
      { name: 'description', value: 'Measures the posture score improvement per campaign phase, showing which ASCAM phases deliver the most security value.' }
    ]
  }
}

resource timeToRemediationSearch 'Microsoft.OperationalInsights/workspaces/savedSearches@2020-08-01' = {
  parent: workspace
  name: 'Humanbound_time_to_remediation'
  properties: {
    category: 'Hunting Queries'
    displayName: 'Humanbound: Time to Remediation Estimation'
    query: loadTextContent('../../sentinel-content/hunting-queries/time-to-remediation.kql')
    tags: [
      { name: 'description', value: 'Estimates remediation velocity by measuring the gap between finding creation and subsequent posture improvements.' }
    ]
  }
}

resource shadowAiInventorySearch 'Microsoft.OperationalInsights/workspaces/savedSearches@2020-08-01' = {
  parent: workspace
  name: 'Humanbound_shadow_ai_inventory'
  properties: {
    category: 'Hunting Queries'
    displayName: 'Humanbound: Shadow-AI Inventory — Unsanctioned AI by Endpoint Exposure'
    query: loadTextContent('../../sentinel-content/hunting-queries/shadow-ai-inventory.kql')
    tags: [
      { name: 'description', value: 'Lists unsanctioned (shadow) AI services discovered by hb-scan, ranked by endpoint exposure — the blind spots Defender AI-SPM does not inventory.' }
      { name: 'tactics', value: 'Discovery' }
    ]
  }
}

resource frameworkCoverageSearch 'Microsoft.OperationalInsights/workspaces/savedSearches@2020-08-01' = {
  parent: workspace
  name: 'Humanbound_framework_coverage'
  properties: {
    category: 'Hunting Queries'
    displayName: 'Humanbound: Framework Coverage — OWASP / ATLAS / NIST / EU AI Act'
    query: loadTextContent('../../sentinel-content/hunting-queries/framework-coverage.kql')
    tags: [
      { name: 'description', value: 'Summarises open findings by the frameworks derived at ingest for one-query CISO reporting across OWASP LLM Top 10, MITRE ATLAS, NIST AI RMF and the EU AI Act.' }
    ]
  }
}
