using '../main.bicep'

// --- Core ---
param location = 'northeurope'                 // Azure region
param workspaceName = 'la-humanbound'          // Log Analytics workspace name
param retentionDays = 90                        // Log retention in days

// --- Sources & features ---
param evidenceIngestion = 'critical-only'       // summary | critical-only | full
param enableHbScanSource = false                // enable the hb-scan shadow-AI webhook source
param enableRetestPlaybook = false              // deploy the critical-incident retest Logic App

// --- Humanbound handshake ---
param organisationId = ''                       // Humanbound organisation id (for registration + retest)
param humanboundApiBase = 'https://api.humanbound.ai'
param humanboundAppBase = 'https://app.humanbound.ai'
// param humanboundApiKey = ''                  // set at install (via --parameters or the wizard); stored in Key Vault

// --- Secrets (generated automatically if omitted) ---
// param webhookSecret = ''                     // platform HMAC secret; leave empty to auto-generate
// param hbscanWebhookSecret = ''               // hb-scan HMAC secret; leave empty to auto-generate

// --- Optional best-effort Defender correlation ---
// param agentResourceMap = '{"<projectId>":"/subscriptions/.../agent"}'
