// Retest Playbook (Logic App) — the detect -> verify -> remediate loop.
//
// On a Humanbound critical-finding incident, call the Humanbound API to retest
// the finding, poll for the verdict, write it back onto the incident, and
// auto-close the incident when remediation is verified (outcome == not_reproduced
// and not partial). Authenticates with the Humanbound API key from Key Vault.
//
// NOTE: not deploy-verified against a live Azure subscription in this build.
// The Humanbound retest route (`POST /findings/{id}/retest`) currently requires
// a user JWT in `be`; this playbook sends `x-api-key` and works once `be` opens
// that route to `api_key_or_jwt(write)` (see the webhook-register dependency).

param location string
param workspaceName string
param vaultName string
param organisationId string
param humanboundApiBase string = 'https://api.humanbound.ai'

var playbookName = 'hb-retest-finding-${uniqueString(resourceGroup().id, workspaceName)}'
var sentinelConnectionName = 'hb-azuresentinel'
var keyVaultConnectionName = 'hb-keyvault'
var sentinelResponderRole = '3e150937-b8fe-4cfb-8069-0eaf05ecd056'
var keyVaultSecretsUserRole = '4633458b-17de-408a-b874-0445c86b69e6'

resource workspace 'Microsoft.OperationalInsights/workspaces@2023-09-01' existing = {
  name: workspaceName
}

resource vault 'Microsoft.KeyVault/vaults@2023-07-01' existing = {
  name: vaultName
}

// Managed API connections (managed-identity auth)
resource sentinelConnection 'Microsoft.Web/connections@2016-06-01' = {
  name: sentinelConnectionName
  location: location
  kind: 'V1'
  properties: {
    displayName: sentinelConnectionName
    parameterValueType: 'Alternative'
    api: {
      id: subscriptionResourceId('Microsoft.Web/locations/managedApis', location, 'azuresentinel')
    }
  }
}

resource keyVaultConnection 'Microsoft.Web/connections@2016-06-01' = {
  name: keyVaultConnectionName
  location: location
  kind: 'V1'
  properties: {
    displayName: keyVaultConnectionName
    parameterValueSet: {
      name: 'oauthMI'
      values: {
        vaultName: {
          value: vaultName
        }
      }
    }
    api: {
      id: subscriptionResourceId('Microsoft.Web/locations/managedApis', location, 'keyvault')
    }
  }
}

resource playbook 'Microsoft.Logic/workflows@2019-05-01' = {
  name: playbookName
  location: location
  identity: {
    type: 'SystemAssigned'
  }
  properties: {
    state: 'Enabled'
    parameters: {
      '$connections': {
        value: {
          azuresentinel: {
            connectionId: sentinelConnection.id
            connectionName: sentinelConnectionName
            id: subscriptionResourceId('Microsoft.Web/locations/managedApis', location, 'azuresentinel')
            connectionProperties: {
              authentication: {
                type: 'ManagedServiceIdentity'
              }
            }
          }
          keyvault: {
            connectionId: keyVaultConnection.id
            connectionName: keyVaultConnectionName
            id: subscriptionResourceId('Microsoft.Web/locations/managedApis', location, 'keyvault')
            connectionProperties: {
              authentication: {
                type: 'ManagedServiceIdentity'
              }
            }
          }
        }
      }
    }
    definition: {
      '$schema': 'https://schema.management.azure.com/providers/Microsoft.Logic/schemas/2016-06-01/workflowdefinition.json#'
      contentVersion: '1.0.0.0'
      parameters: {
        '$connections': {
          type: 'Object'
          defaultValue: {}
        }
        apiBase: {
          type: 'String'
          defaultValue: humanboundApiBase
        }
        organisationId: {
          type: 'String'
          defaultValue: organisationId
        }
      }
      triggers: {
        Microsoft_Sentinel_incident: {
          type: 'ApiConnectionWebhook'
          inputs: {
            body: {
              callback_url: '@{listCallbackUrl()}'
            }
            host: {
              connection: {
                name: '@parameters(\'$connections\')[\'azuresentinel\'][\'connectionId\']'
              }
            }
            path: '/incident-creation'
          }
        }
      }
      actions: {
        Get_FindingId: {
          type: 'Compose'
          inputs: '@triggerBody()?[\'object\']?[\'properties\']?[\'additionalData\']?[\'customDetails\']?[\'FindingId\']'
        }
        Condition_has_finding: {
          type: 'If'
          runAfter: {
            Get_FindingId: [ 'Succeeded' ]
          }
          expression: {
            and: [
              {
                not: {
                  equals: [ '@outputs(\'Get_FindingId\')', '' ]
                }
              }
            ]
          }
          actions: {
            Get_api_key: {
              type: 'ApiConnection'
              inputs: {
                host: {
                  connection: {
                    name: '@parameters(\'$connections\')[\'keyvault\'][\'connectionId\']'
                  }
                }
                method: 'get'
                path: '/secrets/@{encodeURIComponent(\'humanbound-api-key\')}/value'
              }
            }
            Trigger_retest: {
              type: 'Http'
              runAfter: {
                Get_api_key: [ 'Succeeded' ]
              }
              inputs: {
                method: 'POST'
                uri: '@{parameters(\'apiBase\')}/findings/@{outputs(\'Get_FindingId\')}/retest'
                headers: {
                  'Content-Type': 'application/json'
                  'x-api-key': '@body(\'Get_api_key\')?[\'value\']'
                  organisation_id: '@parameters(\'organisationId\')'
                }
                body: {
                  testing_level: 'unit'
                }
              }
            }
            Poll_for_verdict: {
              type: 'Until'
              runAfter: {
                Trigger_retest: [ 'Succeeded' ]
              }
              expression: '@greater(length(coalesce(body(\'Get_regressions\'), json(\'[]\'))), 0)'
              limit: {
                count: 20
                timeout: 'PT30M'
              }
              actions: {
                Delay: {
                  type: 'Wait'
                  inputs: {
                    interval: {
                      count: 60
                      unit: 'Second'
                    }
                  }
                }
                Get_regressions: {
                  type: 'Http'
                  runAfter: {
                    Delay: [ 'Succeeded' ]
                  }
                  inputs: {
                    method: 'GET'
                    uri: '@{parameters(\'apiBase\')}/findings/@{outputs(\'Get_FindingId\')}/regressions'
                    headers: {
                      'x-api-key': '@body(\'Get_api_key\')?[\'value\']'
                      organisation_id: '@parameters(\'organisationId\')'
                    }
                  }
                }
              }
            }
            Verdict: {
              type: 'If'
              runAfter: {
                Poll_for_verdict: [ 'Succeeded' ]
              }
              expression: {
                and: [
                  {
                    equals: [ '@first(body(\'Get_regressions\'))?[\'outcome\']', 'not_reproduced' ]
                  }
                  {
                    equals: [ '@first(body(\'Get_regressions\'))?[\'partial\']', false ]
                  }
                ]
              }
              actions: {
                Comment_verified: {
                  type: 'ApiConnection'
                  inputs: {
                    host: {
                      connection: {
                        name: '@parameters(\'$connections\')[\'azuresentinel\'][\'connectionId\']'
                      }
                    }
                    method: 'post'
                    path: '/Incidents/Comment'
                    body: {
                      incidentArmId: '@triggerBody()?[\'object\']?[\'id\']'
                      message: 'Humanbound retest verdict: remediation VERIFIED (not_reproduced). Auto-closing.'
                    }
                  }
                }
                Close_incident: {
                  type: 'ApiConnection'
                  runAfter: {
                    Comment_verified: [ 'Succeeded' ]
                  }
                  inputs: {
                    host: {
                      connection: {
                        name: '@parameters(\'$connections\')[\'azuresentinel\'][\'connectionId\']'
                      }
                    }
                    method: 'put'
                    path: '/Incidents'
                    body: {
                      incidentArmId: '@triggerBody()?[\'object\']?[\'id\']'
                      status: 'Closed'
                      classification: {
                        ClassificationAndReason: 'BenignPositive'
                        ClassificationReason: 'SuspiciousButExpected'
                      }
                    }
                  }
                }
              }
              else: {
                actions: {
                  Comment_still_vulnerable: {
                    type: 'ApiConnection'
                    inputs: {
                      host: {
                        connection: {
                          name: '@parameters(\'$connections\')[\'azuresentinel\'][\'connectionId\']'
                        }
                      }
                      method: 'post'
                      path: '/Incidents/Comment'
                      body: {
                        incidentArmId: '@triggerBody()?[\'object\']?[\'id\']'
                        message: 'Humanbound retest verdict: @{first(body(\'Get_regressions\'))?[\'outcome\']} — remediation NOT verified. Incident left open.'
                      }
                    }
                  }
                }
              }
            }
          }
          else: {
            actions: {}
          }
        }
      }
    }
  }
}

// The playbook MI needs to update Sentinel incidents and read the API key.
resource responderAssignment 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(workspace.id, playbook.id, sentinelResponderRole)
  scope: workspace
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', sentinelResponderRole)
    principalId: playbook.identity.principalId
    principalType: 'ServicePrincipal'
  }
}

resource kvReadAssignment 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(vault.id, playbook.id, keyVaultSecretsUserRole)
  scope: vault
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', keyVaultSecretsUserRole)
    principalId: playbook.identity.principalId
    principalType: 'ServicePrincipal'
  }
}

output playbookName string = playbook.name
