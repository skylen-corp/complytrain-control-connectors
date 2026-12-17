// The connector's resources in the host resource group: the Function App on the Flex Consumption
// plan, the storage it runs on and keeps its state in, the Key Vault that holds the enrollment
// token and the signing secret, and its monitoring. Then the enrollment step, which fails the
// deployment with ComplyTrain's reason when the token is refused.

targetScope = 'resourceGroup'

param location string
param apiUrl string
param producerCode string
@secure()
param enrollmentToken string
param triggerMode string
param managementGroupId string
param subscriptionIds array
param recheckWaitSeconds int
param logRetentionInDays int
param allowPolicyEvaluation bool
param packageUri string

@description('Differs on every deployment, so the enrollment step runs each time. The connector decides whether there is anything to do: the same token again changes nothing.')
param enrollmentRun string = utcNow()

var suffix = uniqueString(resourceGroup().id)
var functionAppName = 'ct-connector-${suffix}'
var storageAccountName = 'ctconnector${suffix}'
var keyVaultName = 'ct-kv-${suffix}'
var deploymentContainerName = 'app-package'
var stateTableName = 'connectorstate'
var workQueueName = 'connector-work'

// Built-in role ids, the same in every Azure tenant.
var storageBlobDataOwnerRoleId = 'b7e6dc6d-f1e8-4753-8033-0f276bb0955b'
var storageQueueDataContributorRoleId = '974c5e8b-45b9-4653-ba55-5f855dd0fb88'
var storageTableDataContributorRoleId = '0a9a7e1f-b9d0-4cc4-a60d-0319b160aaa3'
var keyVaultSecretsOfficerRoleId = 'b86a8fe4-44ce-4948-aee5-eccb2c155cd7'
var monitoringMetricsPublisherRoleId = '3913510d-42f4-4e42-8a64-420c390055eb'

resource workspace 'Microsoft.OperationalInsights/workspaces@2023-09-01' = {
  name: functionAppName
  location: location
  properties: {
    sku: {
      name: 'PerGB2018'
    }
    retentionInDays: logRetentionInDays
  }
}

// Telemetry is accepted only from the Function App's identity, not from anyone holding the connection string.
resource insights 'Microsoft.Insights/components@2020-02-02' = {
  name: functionAppName
  location: location
  kind: 'web'
  properties: {
    Application_Type: 'web'
    WorkspaceResourceId: workspace.id
    DisableLocalAuth: true
  }
}

// The Function App reaches its storage with its identity only, so shared keys are switched off.
resource storage 'Microsoft.Storage/storageAccounts@2024-01-01' = {
  // checkov:skip=CKV_AZURE_35:The Flex Consumption plan reaches its storage over the public endpoint unless the app is joined to a virtual network, which this connector does not need; only Microsoft Entra-authorized requests are accepted.
  // checkov:skip=CKV_AZURE_59:As CKV_AZURE_35: the public endpoint stays reachable, and shared keys are off so only the app's identity is authorized.
  // checkov:skip=CKV_AZURE_206:The account holds a lease, nonces, waiting re-checks and the deployed package, all of which the connector or the next deployment recreates; zone or geo replication would protect nothing.
  // checkov:skip=CKV_AZURE_43:The name is 'ctconnector' and a 13-character uniqueString: 24 lowercase letters and digits, within the naming rules; checkov cannot evaluate the interpolation.
  name: storageAccountName
  location: location
  kind: 'StorageV2'
  sku: {
    name: 'Standard_LRS'
  }
  properties: {
    accessTier: 'Hot'
    allowBlobPublicAccess: false
    allowCrossTenantReplication: false
    allowSharedKeyAccess: false
    defaultToOAuthAuthentication: true
    minimumTlsVersion: 'TLS1_2'
    supportsHttpsTrafficOnly: true
    publicNetworkAccess: 'Enabled'
    networkAcls: {
      defaultAction: 'Allow'
      bypass: 'AzureServices'
    }
  }
}

resource blobService 'Microsoft.Storage/storageAccounts/blobServices@2024-01-01' = {
  parent: storage
  name: 'default'
}

// Flex Consumption keeps the deployed package here.
resource deploymentContainer 'Microsoft.Storage/storageAccounts/blobServices/containers@2024-01-01' = {
  parent: blobService
  name: deploymentContainerName
  properties: {
    publicAccess: 'None'
  }
}

resource tableService 'Microsoft.Storage/storageAccounts/tableServices@2024-01-01' = {
  parent: storage
  name: 'default'
}

// The worker's lease, trigger nonces and the re-checks waiting for a fresh evaluation.
resource stateTable 'Microsoft.Storage/storageAccounts/tableServices/tables@2024-01-01' = {
  parent: tableService
  name: stateTableName
}

resource queueService 'Microsoft.Storage/storageAccounts/queueServices@2024-01-01' = {
  parent: storage
  name: 'default'
}

// Accepted triggers and the worker's own wake-ups, which stay invisible until they are due.
resource workQueue 'Microsoft.Storage/storageAccounts/queueServices/queues@2024-01-01' = {
  parent: queueService
  name: workQueueName
}

// Access by Azure RBAC only. Purge protection stays off so an uninstall can remove the vault
// completely, and soft-deleted vaults are kept for the shortest time Azure allows.
resource vault 'Microsoft.KeyVault/vaults@2024-11-01' = {
  // checkov:skip=CKV_AZURE_42:Soft delete is on (7 days); checkov counts recoverability only with purge protection, which stays off so an uninstall can remove the vault.
  // checkov:skip=CKV_AZURE_110:Purge protection would keep a deleted vault's name and contents for up to 90 days after an uninstall; the vault holds one signing secret that ComplyTrain can revoke and reissue.
  // checkov:skip=CKV_AZURE_109:The Flex Consumption app reaches the vault over its public endpoint unless joined to a virtual network, which this connector does not need; only the app's identity is authorized (RBAC).
  // checkov:skip=CKV_AZURE_189:As CKV_AZURE_109: public network access stays enabled, and access is authorized by RBAC.
  name: keyVaultName
  location: location
  properties: {
    tenantId: tenant().tenantId
    sku: {
      family: 'A'
      name: 'standard'
    }
    enableRbacAuthorization: true
    enableSoftDelete: true
    softDeleteRetentionInDays: 7
    publicNetworkAccess: 'Enabled'
    networkAcls: {
      defaultAction: 'Allow'
      bypass: 'AzureServices'
    }
  }
}

// Written through Azure Resource Manager, so the person deploying needs no access to the vault's
// contents. The connector keeps its signing secret in a secret of its own, which this template
// never touches, so deploying again does not undo an enrollment.
resource enrollmentTokenSecret 'Microsoft.KeyVault/vaults/secrets@2024-11-01' = {
  // checkov:skip=CKV_AZURE_41:The token is single-use and ComplyTrain enforces its expiry; once spent the secret is inert, and an expiry here would only make a redeployment with the same parameters fail.
  parent: vault
  name: 'enrollment-token'
  properties: {
    value: enrollmentToken
    contentType: 'text/plain'
  }
}

// Every read of the signing secret is recorded.
resource vaultAudit 'Microsoft.Insights/diagnosticSettings@2021-05-01-preview' = {
  scope: vault
  name: 'audit'
  properties: {
    workspaceId: workspace.id
    logs: [
      {
        categoryGroup: 'audit'
        enabled: true
      }
    ]
  }
}

resource plan 'Microsoft.Web/serverfarms@2024-11-01' = {
  // checkov:skip=CKV_AZURE_225:Zone redundancy is not offered for Flex Consumption in every region a customer may choose; a zone outage delays checks by minutes, since work waits in the queue and ComplyTrain's schedule.
  name: functionAppName
  location: location
  kind: 'functionapp'
  sku: {
    name: 'FC1'
    tier: 'FlexConsumption'
  }
  properties: {
    reserved: true
  }
}

resource site 'Microsoft.Web/sites@2024-11-01' = {
  // checkov:skip=CKV_AZURE_17:Callers do not present client certificates: ComplyTrain signs each trigger (HMAC over the body, timestamp and nonce), and the receiver refuses anything unsigned.
  // checkov:skip=CKV_AZURE_213:Flex Consumption has no health check setting; the platform replaces failed instances, and the timer and queue retry the work.
  // checkov:skip=CKV_AZURE_222:ComplyTrain must reach the trigger receiver in webhook mode, and the install's enrollment step must reach the enroll endpoint; both are verified by signature or answer nothing secret.
  // checkov:skip=CKV_AZURE_212:Flex Consumption scales from zero and has no fixed worker count; failover is the platform's scaling across instances.
  name: functionAppName
  location: location
  kind: 'functionapp,linux'
  identity: {
    type: 'SystemAssigned'
  }
  dependsOn: [
    deploymentContainer
    stateTable
    workQueue
  ]
  properties: {
    serverFarmId: plan.id
    httpsOnly: true
    publicNetworkAccess: 'Enabled'
    siteConfig: {
      minTlsVersion: '1.2'
      ftpsState: 'Disabled'
      http20Enabled: true
      appSettings: [
        {
          name: 'AzureWebJobsStorage__accountName'
          value: storage.name
        }
        {
          name: 'APPLICATIONINSIGHTS_CONNECTION_STRING'
          value: insights.properties.ConnectionString
        }
        {
          name: 'APPLICATIONINSIGHTS_AUTHENTICATION_STRING'
          value: 'Authorization=AAD'
        }
        {
          name: 'COMPLYTRAIN_API_URL'
          value: apiUrl
        }
        {
          name: 'COMPLYTRAIN_PRODUCER_CODE'
          value: producerCode
        }
        {
          name: 'TRIGGER_MODE'
          value: triggerMode
        }
        {
          // Every minute in poll mode; every 15 minutes in webhook mode, as the sweep for a trigger that never arrived.
          name: 'TICK_SCHEDULE'
          value: triggerMode == 'poll' ? '0 */1 * * * *' : '0 */15 * * * *'
        }
        {
          name: 'INSTALLED_WITH'
          value: 'bicep'
        }
        {
          name: 'POLICY_EVALUATION'
          value: allowPolicyEvaluation ? 'enabled' : 'disabled'
        }
        {
          name: 'SCOPE_MANAGEMENT_GROUP_ID'
          value: managementGroupId
        }
        {
          name: 'SCOPE_SUBSCRIPTION_IDS'
          value: join(subscriptionIds, ',')
        }
        {
          name: 'COMPLYTRAIN_AZURE_TENANT_ID'
          value: tenant().tenantId
        }
        {
          name: 'KEY_VAULT_URL'
          value: vault.properties.vaultUri
        }
        {
          name: 'STORAGE_TABLE_ENDPOINT'
          value: storage.properties.primaryEndpoints.table
        }
        {
          name: 'STORAGE_QUEUE_ENDPOINT'
          value: storage.properties.primaryEndpoints.queue
        }
        {
          name: 'STATE_TABLE'
          value: stateTableName
        }
        {
          name: 'WORK_QUEUE'
          value: workQueueName
        }
        {
          name: 'RECHECK_WAIT_SECONDS'
          value: string(recheckWaitSeconds)
        }
      ]
    }
    functionAppConfig: {
      deployment: {
        storage: {
          type: 'blobContainer'
          value: '${storage.properties.primaryEndpoints.blob}${deploymentContainerName}'
          authentication: {
            type: 'SystemAssignedIdentity'
          }
        }
      }
      scaleAndConcurrency: {
        // Runs never overlap (the worker holds a lease), so a few instances cover triggers arriving together.
        maximumInstanceCount: 10
        instanceMemoryMB: 512
      }
      runtime: {
        name: 'node'
        version: '24'
      }
    }
  }
}

// Deployment goes through Azure Resource Manager and the app's identity; nobody needs a publishing password.
resource scmBasicAuth 'Microsoft.Web/sites/basicPublishingCredentialsPolicies@2024-11-01' = {
  parent: site
  name: 'scm'
  properties: {
    allow: false
  }
}

resource blobDataOwner 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  scope: storage
  name: guid(storage.id, site.id, storageBlobDataOwnerRoleId)
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', storageBlobDataOwnerRoleId)
    principalId: site.identity.principalId
    principalType: 'ServicePrincipal'
  }
}

resource queueDataContributor 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  scope: storage
  name: guid(storage.id, site.id, storageQueueDataContributorRoleId)
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', storageQueueDataContributorRoleId)
    principalId: site.identity.principalId
    principalType: 'ServicePrincipal'
  }
}

resource tableDataContributor 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  scope: storage
  name: guid(storage.id, site.id, storageTableDataContributorRoleId)
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', storageTableDataContributorRoleId)
    principalId: site.identity.principalId
    principalType: 'ServicePrincipal'
  }
}

// Reads the enrollment token, and writes and reads the connector's own credentials.
resource secretsOfficer 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  scope: vault
  name: guid(vault.id, site.id, keyVaultSecretsOfficerRoleId)
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', keyVaultSecretsOfficerRoleId)
    principalId: site.identity.principalId
    principalType: 'ServicePrincipal'
  }
}

resource metricsPublisher 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  scope: insights
  name: guid(insights.id, site.id, monitoringMetricsPublisherRoleId)
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', monitoringMetricsPublisherRoleId)
    principalId: site.identity.principalId
    principalType: 'ServicePrincipal'
  }
}

// The package is fetched from packageUri and kept in the deployment container, which the app's identity owns.
resource code 'Microsoft.Web/sites/extensions@2024-11-01' = {
  parent: site
  name: 'onedeploy'
  dependsOn: [
    blobDataOwner
  ]
  // Bicep's type for this extension lacks its properties; Microsoft documents them for Flex
  // Consumption deployments (learn.microsoft.com/azure/azure-functions/functions-infrastructure-as-code).
  #disable-next-line BCP187
  properties: {
    packageUri: packageUri
    remoteBuild: false
  }
}

// Asks the Function App to enroll (template/enroll.sh) and fails the deployment with ComplyTrain's
// reason when it cannot. The script runs without an identity and signs in to nothing: it calls the
// app's own enroll endpoint, which reads the token from the vault.
resource enrollment 'Microsoft.Resources/deploymentScripts@2023-08-01' = {
  name: 'complytrain-enrollment'
  location: location
  kind: 'AzureCLI'
  dependsOn: [
    code
    enrollmentTokenSecret
    secretsOfficer
    tableDataContributor
    queueDataContributor
  ]
  properties: {
    azCliVersion: '2.89.1'
    forceUpdateTag: enrollmentRun
    timeout: 'PT30M'
    retentionInterval: 'PT1H'
    cleanupPreference: 'OnSuccess'
    environmentVariables: [
      {
        name: 'ENROLL_URL'
        value: 'https://${site.properties.defaultHostName}/api/enroll'
      }
    ]
    scriptContent: loadTextContent('../enroll.sh')
  }
}

output principalId string = site.identity.principalId
output functionAppName string = site.name
output secretFingerprint string = enrollment.properties.outputs.secretFingerprint
