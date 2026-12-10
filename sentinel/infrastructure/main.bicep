// Humanbound Sentinel Connector — Infrastructure
// Deploys: Log Analytics + Custom Table + DCE + DCR + Sentinel + Content +
//          Key Vault (secrets) + Connector Function App + (optional) Retest Playbook

targetScope = 'resourceGroup'

@description('Azure region for all resources')
param location string = resourceGroup().location

@description('Name of the Log Analytics workspace')
param workspaceName string = 'la-humanbound'

@description('Data retention in days')
param retentionDays int = 90

@description('Evidence replication tier (ingest-cost / residency control)')
@allowed([
  'summary'
  'critical-only'
  'full'
])
param evidenceIngestion string = 'critical-only'

@description('Enable the hb-scan (shadow-AI) webhook source')
param enableHbScanSource bool = false

@description('Deploy the critical-incident retest playbook (Logic App)')
param enableRetestPlaybook bool = false

@description('Humanbound organisation id (for webhook registration + retest)')
param organisationId string = ''

@description('Humanbound API base URL')
param humanboundApiBase string = 'https://api.humanbound.ai'

@description('Humanbound app base URL (evidence deep links)')
param humanboundAppBase string = 'https://app.humanbound.ai'

@description('Optional JSON map projectId -> Azure resourceId (best-effort entity correlation)')
param agentResourceMap string = ''

@description('Platform webhook HMAC secret (generated if left empty)')
@secure()
param webhookSecret string = newGuid()

@description('hb-scan webhook HMAC secret (generated if left empty)')
@secure()
param hbscanWebhookSecret string = newGuid()

@description('Humanbound API key from the console (stored in Key Vault)')
@secure()
param humanboundApiKey string = ''

// --- Log Analytics Workspace + Custom Table ---
module logAnalytics 'modules/log-analytics.bicep' = {
  name: 'log-analytics'
  params: {
    location: location
    workspaceName: workspaceName
    retentionDays: retentionDays
  }
}

// --- Data Collection Endpoint + Rule ---
module dataCollection 'modules/data-collection.bicep' = {
  name: 'data-collection'
  params: {
    location: location
    workspaceId: logAnalytics.outputs.workspaceId
    workspaceName: workspaceName
  }
}

// --- Key Vault (webhook secrets + API key) ---
module keyVault 'modules/key-vault.bicep' = {
  name: 'key-vault'
  params: {
    location: location
    workspaceName: workspaceName
    webhookSecret: webhookSecret
    hbscanWebhookSecret: hbscanWebhookSecret
    humanboundApiKey: humanboundApiKey
  }
}

// --- Enable Microsoft Sentinel ---
module sentinel 'modules/sentinel.bicep' = {
  name: 'sentinel'
  params: {
    workspaceName: workspaceName
    location: location
  }
  dependsOn: [logAnalytics]
}

// --- Sentinel Content (CISO Portal Dashboard + Analytic Rules + Hunting Queries) ---
module sentinelContent 'modules/sentinel-content.bicep' = {
  name: 'sentinel-content'
  params: {
    workspaceName: workspaceName
    location: location
  }
  dependsOn: [sentinel]
}

// --- Connector Azure Function ---
module connectorFunction 'modules/connector-function.bicep' = {
  name: 'connector-function'
  params: {
    location: location
    workspaceName: workspaceName
    dceEndpoint: dataCollection.outputs.dceEndpoint
    dcrImmutableId: dataCollection.outputs.dcrImmutableId
    dcrResourceId: dataCollection.outputs.dcrResourceId
    vaultName: keyVault.outputs.vaultName
    evidenceIngestion: evidenceIngestion
    enableHbScanSource: enableHbScanSource
    humanboundApiBase: humanboundApiBase
    humanboundAppBase: humanboundAppBase
    agentResourceMap: agentResourceMap
  }
}

// --- Retest Playbook (optional Logic App) ---
module retestPlaybook 'modules/retest-playbook.bicep' = if (enableRetestPlaybook) {
  name: 'retest-playbook'
  params: {
    location: location
    workspaceName: workspaceName
    vaultName: keyVault.outputs.vaultName
    organisationId: organisationId
    humanboundApiBase: humanboundApiBase
  }
  dependsOn: [sentinel]
}

// --- Outputs ---
output workspaceId string = logAnalytics.outputs.workspaceId
output workspaceName string = workspaceName
output dceEndpoint string = dataCollection.outputs.dceEndpoint
output dcrImmutableId string = dataCollection.outputs.dcrImmutableId
output streamName string = 'Custom-AISecurityEvents_CL'
output keyVaultName string = keyVault.outputs.vaultName
output connectorFunctionName string = connectorFunction.outputs.functionAppName
output connectorUrl string = connectorFunction.outputs.functionAppUrl
output connectorHbScanUrl string = connectorFunction.outputs.functionAppHbScanUrl
output connectorStorageAccount string = connectorFunction.outputs.storageAccountName
output connectorPackageContainer string = connectorFunction.outputs.packageContainer
output connectorPackageBlobName string = connectorFunction.outputs.packageBlobName
output cisoDashboardId string = sentinelContent.outputs.dashboardId
output cisoDashboardUrl string = 'https://portal.azure.com/#@/dashboard/arm${sentinelContent.outputs.dashboardId}'
