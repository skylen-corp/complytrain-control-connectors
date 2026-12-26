// The public release storage of the ComplyTrain Azure connector (skylen-corp/complytrain#5525): the
// storage account complytrainconnectors with the container azure, holding <version>/released-package.zip,
// <version>/connector.json and latest/connector.json. Anyone may read a blob; nobody may list the
// container. The Azure portal's Deploy to Azure fetches the template from the browser, so the blob
// service allows GET from https://portal.azure.com.
//
// Deployed once, in the Skylen subscription, by a person:
//
//   1. The identity the release workflow signs in with, federated to GitHub Actions (no secret is stored):
//
//      az ad app create --display-name complytrain-connectors-release-publisher
//      az ad sp create --id <appId>
//      az ad app federated-credential create --id <appId> --parameters '{
//        "name": "azure-release",
//        "issuer": "https://token.actions.githubusercontent.com",
//        "subject": "repo:skylen-corp@230693845/complytrain-control-connectors@1491321129:environment:azure-release",
//        "audiences": ["api://AzureADTokenExchange"]}'
//
//      The repository uses GitHub's immutable subject claim (owner and repository by name and id), so a
//      repository renamed or re-created under the same name cannot sign in. Read the prefix with:
//      gh api repos/skylen-corp/complytrain-control-connectors/actions/oidc/customization/sub --jq .sub_claim_prefix
//
//   2. This template, with that service principal's object id:
//
//      az group create --name complytrain-connectors-release --location northeurope
//      az deployment group create --resource-group complytrain-connectors-release \
//        --template-file distribution/azure/release-storage.bicep \
//        --parameters publisherPrincipalId=<service principal object id>
//
//   3. The repository variables AZURE_RELEASE_CLIENT_ID (the appId) and AZURE_RELEASE_TENANT_ID. The
//      service principal holds a role on the container only, so it signs in without a subscription. The
//      azure-release environment accepts deployments from azure-v* tags only (repository settings), so a
//      branch cannot publish.

@description('Where the storage account lives. Readers anywhere fetch from it.')
param location string = resourceGroup().location

@description('The object id of the release workflow\'s service principal, which may write blobs into the container.')
param publisherPrincipalId string

var storageBlobDataContributor = subscriptionResourceId('Microsoft.Authorization/roleDefinitions', 'ba92f5b4-2d11-453d-a403-e96b0029c9fe')

resource account 'Microsoft.Storage/storageAccounts@2024-01-01' = {
  name: 'complytrainconnectors'
  location: location
  kind: 'StorageV2'
  sku: {
    name: 'Standard_ZRS'
  }
  tags: {
    purpose: 'complytrain-connector-releases'
  }
  properties: {
    accessTier: 'Hot'
    // Anonymous read of the container's blobs is the point of this account.
    allowBlobPublicAccess: true
    // Writers sign in with Entra ID; no account key or SAS is ever used.
    allowSharedKeyAccess: false
    defaultToOAuthAuthentication: true
    minimumTlsVersion: 'TLS1_2'
    supportsHttpsTrafficOnly: true
    allowCrossTenantReplication: false
    publicNetworkAccess: 'Enabled'
  }
}

resource blobService 'Microsoft.Storage/storageAccounts/blobServices@2024-01-01' = {
  parent: account
  name: 'default'
  properties: {
    isVersioningEnabled: true
    deleteRetentionPolicy: {
      enabled: true
      days: 30
    }
    containerDeleteRetentionPolicy: {
      enabled: true
      days: 30
    }
    cors: {
      corsRules: [
        {
          allowedOrigins: ['https://portal.azure.com']
          allowedMethods: ['GET', 'HEAD']
          allowedHeaders: ['*']
          exposedHeaders: ['*']
          maxAgeInSeconds: 3600
        }
      ]
    }
  }
}

resource container 'Microsoft.Storage/storageAccounts/blobServices/containers@2024-01-01' = {
  parent: blobService
  name: 'azure'
  properties: {
    publicAccess: 'Blob'
  }
}

resource publisherCanWrite 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  scope: container
  name: guid(container.id, publisherPrincipalId, storageBlobDataContributor)
  properties: {
    roleDefinitionId: storageBlobDataContributor
    principalId: publisherPrincipalId
    principalType: 'ServicePrincipal'
  }
}

output blobEndpoint string = account.properties.primaryEndpoints.blob
