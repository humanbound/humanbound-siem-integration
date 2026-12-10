// Connector Azure Function — receives webhooks, pushes to Log Analytics.
// Uses a system-assigned managed identity with:
//   - Monitoring Metrics Publisher on the DCR (ingest)
//   - Key Vault Secrets User on the connector vault (read webhook secrets + API key)
//   - Storage Blob Data Reader on its own storage account (read the run-from-package zip)
// Secrets are injected as Key Vault references; nothing secret is stored in plain app settings.

param location string
param workspaceName string
param dceEndpoint string
param dcrImmutableId string
param streamName string = 'Custom-AISecurityEvents_CL'
param dcrResourceId string

@description('Name of the connector Key Vault holding webhook secrets + API key')
param vaultName string

@description('Evidence replication tier: summary | critical-only | full')
param evidenceIngestion string = 'critical-only'

@description('Enable the hb-scan (shadow-AI) webhook source')
param enableHbScanSource bool = false

@description('Humanbound API base URL (for registration + retest)')
param humanboundApiBase string = 'https://api.humanbound.ai'

@description('Humanbound app base URL (for evidence deep links)')
param humanboundAppBase string = 'https://app.humanbound.ai'

@description('Optional JSON map of projectId -> Azure resourceId for best-effort entity correlation')
param agentResourceMap string = ''

var suffix = uniqueString(resourceGroup().id, workspaceName)
var storageAccountName = 'sthbconn${suffix}'
var functionAppName = 'func-hb-connector-${suffix}'
var appServicePlanName = 'asp-hb-connector-${suffix}'

// Connector code is served to the Function App from its OWN storage account
// (private container, read via the app's managed identity). The CLI uploads an
// integrity-verified release zip here; nothing is fetched from a public URL at
// runtime.
var packageContainer = 'app-package'
var packageBlobName = 'connector.zip'
var packageBlobUrl = '${storageAccount.properties.primaryEndpoints.blob}${packageContainer}/${packageBlobName}'

var monitoringMetricsPublisher = '3913510d-42f4-4e42-8a64-420c390055eb'
var keyVaultSecretsUser = '4633458b-17de-408a-b874-0445c86b69e6'
var storageBlobDataReader = '2a2b9908-6ea1-4ae2-8e65-a410df84e7d1'

resource vault 'Microsoft.KeyVault/vaults@2023-07-01' existing = {
  name: vaultName
}

resource storageAccount 'Microsoft.Storage/storageAccounts@2023-05-01' = {
  name: storageAccountName
  location: location
  sku: { name: 'Standard_LRS' }
  kind: 'StorageV2'
  properties: {
    supportsHttpsTrafficOnly: true
    minimumTlsVersion: 'TLS1_2'
  }
}

// Private container holding the connector run-from-package zip (no public access).
resource blobService 'Microsoft.Storage/storageAccounts/blobServices@2023-05-01' = {
  parent: storageAccount
  name: 'default'
}

resource packageContainerResource 'Microsoft.Storage/storageAccounts/blobServices/containers@2023-05-01' = {
  parent: blobService
  name: packageContainer
  properties: {
    publicAccess: 'None'
  }
}

resource appServicePlan 'Microsoft.Web/serverfarms@2023-12-01' = {
  name: appServicePlanName
  location: location
  sku: {
    name: 'Y1'
    tier: 'Dynamic'
  }
  kind: 'linux'
  properties: {
    reserved: true
  }
}

resource functionApp 'Microsoft.Web/sites@2023-12-01' = {
  name: functionAppName
  location: location
  kind: 'functionapp,linux'
  identity: {
    type: 'SystemAssigned'
  }
  properties: {
    serverFarmId: appServicePlan.id
    httpsOnly: true
    siteConfig: {
      linuxFxVersion: 'PYTHON|3.11'
      appSettings: [
        { name: 'AzureWebJobsStorage', value: 'DefaultEndpointsProtocol=https;AccountName=${storageAccount.name};EndpointSuffix=${environment().suffixes.storage};AccountKey=${storageAccount.listKeys().keys[0].value}' }
        { name: 'FUNCTIONS_EXTENSION_VERSION', value: '~4' }
        { name: 'FUNCTIONS_WORKER_RUNTIME', value: 'python' }
        { name: 'AzureWebJobsFeatureFlags', value: 'EnableWorkerIndexing' }
        // Run from the integrity-verified package in this app's own private
        // blob, read via the system-assigned identity (no SAS, no public fetch).
        // The CLI uploads the zip, then restarts the app.
        { name: 'WEBSITE_RUN_FROM_PACKAGE', value: packageBlobUrl }
        { name: 'DCE_ENDPOINT', value: dceEndpoint }
        { name: 'DCR_IMMUTABLE_ID', value: dcrImmutableId }
        { name: 'STREAM_NAME', value: streamName }
        { name: 'EVIDENCE_TIER', value: evidenceIngestion }
        { name: 'ENABLE_HBSCAN_SOURCE', value: string(enableHbScanSource) }
        { name: 'HUMANBOUND_API_BASE', value: humanboundApiBase }
        { name: 'HUMANBOUND_APP_BASE', value: humanboundAppBase }
        { name: 'AGENT_RESOURCE_MAP', value: agentResourceMap }
        { name: 'WEBHOOK_SECRET', value: '@Microsoft.KeyVault(VaultName=${vaultName};SecretName=webhook-secret)' }
        { name: 'HBSCAN_WEBHOOK_SECRET', value: '@Microsoft.KeyVault(VaultName=${vaultName};SecretName=hbscan-webhook-secret)' }
        { name: 'HUMANBOUND_API_KEY', value: '@Microsoft.KeyVault(VaultName=${vaultName};SecretName=humanbound-api-key)' }
      ]
    }
  }
}

// Monitoring Metrics Publisher on the DCR (ingest to Log Analytics)
resource dcrRoleAssignment 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(dcrResourceId, functionApp.id, monitoringMetricsPublisher)
  scope: resourceGroup()
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', monitoringMetricsPublisher)
    principalId: functionApp.identity.principalId
    principalType: 'ServicePrincipal'
  }
}

// Key Vault Secrets User on the connector vault (read webhook secrets + API key)
resource kvRoleAssignment 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(vault.id, functionApp.id, keyVaultSecretsUser)
  scope: vault
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', keyVaultSecretsUser)
    principalId: functionApp.identity.principalId
    principalType: 'ServicePrincipal'
  }
}

// Storage Blob Data Reader on its own storage account, so the Function App can
// read the run-from-package zip via managed identity (no SAS, no public URL).
resource storageRoleAssignment 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(storageAccount.id, functionApp.id, storageBlobDataReader)
  scope: storageAccount
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', storageBlobDataReader)
    principalId: functionApp.identity.principalId
    principalType: 'ServicePrincipal'
  }
}

output functionAppName string = functionApp.name
output functionAppUrl string = 'https://${functionApp.properties.defaultHostName}/api/webhook'
output functionAppHbScanUrl string = 'https://${functionApp.properties.defaultHostName}/api/hbscan'
output functionAppPrincipalId string = functionApp.identity.principalId
output storageAccountName string = storageAccount.name
output packageContainer string = packageContainer
output packageBlobName string = packageBlobName
