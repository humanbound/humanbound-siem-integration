// Key Vault for connector secrets: the platform HMAC webhook secret, the
// hb-scan HMAC webhook secret, and the Humanbound API key (install handshake).
// RBAC-authorised; the Function App's managed identity is granted
// Key Vault Secrets User by the connector-function module (scoped to this vault).

param location string
param workspaceName string

@secure()
param webhookSecret string

@secure()
param hbscanWebhookSecret string

@secure()
param humanboundApiKey string

var vaultName = take('kvhb${uniqueString(resourceGroup().id, workspaceName)}', 24)

resource vault 'Microsoft.KeyVault/vaults@2023-07-01' = {
  name: vaultName
  location: location
  properties: {
    sku: {
      family: 'A'
      name: 'standard'
    }
    tenantId: tenant().tenantId
    enableRbacAuthorization: true
    enableSoftDelete: true
    softDeleteRetentionInDays: 7
    publicNetworkAccess: 'Enabled'
  }
}

resource webhookSecretRes 'Microsoft.KeyVault/vaults/secrets@2023-07-01' = {
  parent: vault
  name: 'webhook-secret'
  properties: {
    value: webhookSecret
  }
}

resource hbscanSecretRes 'Microsoft.KeyVault/vaults/secrets@2023-07-01' = {
  parent: vault
  name: 'hbscan-webhook-secret'
  properties: {
    value: hbscanWebhookSecret
  }
}

// Only create the API-key secret when one was supplied at install.
resource apiKeySecretRes 'Microsoft.KeyVault/vaults/secrets@2023-07-01' = if (!empty(humanboundApiKey)) {
  parent: vault
  name: 'humanbound-api-key'
  properties: {
    value: humanboundApiKey
  }
}

output vaultName string = vault.name
output vaultId string = vault.id
output webhookSecretUri string = webhookSecretRes.properties.secretUri
output hbscanSecretUri string = hbscanSecretRes.properties.secretUri
output apiKeySecretName string = 'humanbound-api-key'
