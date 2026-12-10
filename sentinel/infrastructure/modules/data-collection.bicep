// Data Collection Endpoint + Data Collection Rule
// Receives events via Logs Ingestion API and transforms to AISecurityEvents_CL schema

param location string
param workspaceId string
param workspaceName string

var dceName = 'dce-${workspaceName}'
var dcrName = 'dcr-${workspaceName}'

resource dce 'Microsoft.Insights/dataCollectionEndpoints@2022-06-01' = {
  name: dceName
  location: location
  properties: {
    networkAcls: {
      publicNetworkAccess: 'Enabled'
    }
  }
}

resource dcr 'Microsoft.Insights/dataCollectionRules@2022-06-01' = {
  name: dcrName
  location: location
  properties: {
    dataCollectionEndpointId: dce.id
    streamDeclarations: {
      'Custom-AISecurityEvents_CL': {
        columns: [
          { name: 'TimeGenerated', type: 'datetime' }
          { name: 'EventType', type: 'string' }
          { name: 'Source', type: 'string' }
          { name: 'OrganisationId', type: 'string' }
          { name: 'ProjectId', type: 'string' }
          { name: 'Severity', type: 'string' }
          { name: 'Title', type: 'string' }
          { name: 'Description', type: 'string' }
          { name: 'Category', type: 'string' }
          { name: 'ThreatClass', type: 'string' }
          { name: 'OwaspId', type: 'string' }
          { name: 'OwaspCategory', type: 'string' }
          { name: 'AtlasTechnique', type: 'string' }
          { name: 'NistFunction', type: 'string' }
          { name: 'EuAiActTier', type: 'string' }
          { name: 'FindingId', type: 'string' }
          { name: 'FindingStatus', type: 'string' }
          { name: 'OldGrade', type: 'string' }
          { name: 'NewGrade', type: 'string' }
          { name: 'PostureScore', type: 'real' }
          { name: 'DriftMagnitude', type: 'real' }
          { name: 'CampaignPhase', type: 'string' }
          { name: 'BeforeScore', type: 'real' }
          { name: 'AfterScore', type: 'real' }
          { name: 'OldPhase', type: 'string' }
          { name: 'NewPhase', type: 'string' }
          { name: 'OccurrenceCount', type: 'int' }
          { name: 'AgentResourceId', type: 'string' }
          { name: 'Account', type: 'string' }
          { name: 'Host', type: 'string' }
          { name: 'EvidenceSummary', type: 'string' }
          { name: 'EvidenceFull', type: 'string' }
          { name: 'EvidenceUrl', type: 'string' }
          { name: 'AssetName', type: 'string' }
          { name: 'AssetKind', type: 'string' }
          { name: 'Sanctioned', type: 'boolean' }
          { name: 'EndpointCount', type: 'int' }
          { name: 'Discovered', type: 'int' }
          { name: 'Tested', type: 'int' }
          { name: 'RawPayload', type: 'dynamic' }
        ]
      }
    }
    destinations: {
      logAnalytics: [
        {
          workspaceResourceId: workspaceId
          name: 'la-destination'
        }
      ]
    }
    dataFlows: [
      {
        streams: ['Custom-AISecurityEvents_CL']
        destinations: ['la-destination']
        transformKql: 'source'
        outputStream: 'Custom-AISecurityEvents_CL'
      }
    ]
  }
}

output dceEndpoint string = dce.properties.logsIngestion.endpoint
output dcrImmutableId string = dcr.properties.immutableId
output dcrResourceId string = dcr.id
