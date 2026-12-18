// The ComplyTrain control connector for Azure.
//
// Deployed at a management group that holds both the management group to read and the host
// subscription (the tenant root group always does). It creates:
// - a resource group in the host subscription, holding a Function App on the Flex Consumption plan
//   with its storage, Key Vault and monitoring;
// - read access for the Function App's managed identity at the management group it reads: Reader,
//   Security Reader and, unless switched off, the right to start Azure Policy evaluation scans.
//
// The install enrolls with ComplyTrain before it completes: a refused token or an unreachable
// ComplyTrain fails the deployment with ComplyTrain's reason.

targetScope = 'managementGroup'

metadata description = 'ComplyTrain control connector: reads Defender for Cloud and Azure Policy results and reports them to ComplyTrain.'

@description('The ComplyTrain API address of your organisation, for example https://acme.api.complytrain.net.')
param apiUrl string

@description('The producer code ComplyTrain showed when it issued the enrollment token.')
param producerCode string

@secure()
@description('The one-time enrollment token from ComplyTrain. The connector exchanges it for its signing secret at install; to enroll again, deploy again with a new token.')
param enrollmentToken string

@allowed([
  'poll'
  'webhook'
])
@description('poll: the connector asks ComplyTrain for work every minute and needs no inbound endpoint. webhook: ComplyTrain calls the Function App, verified by signature, and the connector asks for work every 15 minutes as well.')
param triggerMode string = 'poll'

@description('The management group the connector reads, nested groups and subscriptions included. Its managed identity gets Reader and Security Reader there.')
param managementGroupId string = managementGroup().name

@description('Subscriptions in that management group to read. Empty reads all of them.')
param subscriptionIds array = []

@description('Where the connector\'s resources are created.')
param location string = deployment().location

@description('The subscription the connector runs in. It must be in the management group this template is deployed at.')
@minLength(36)
@maxLength(36)
param hostSubscriptionId string

@description('The resource group the template creates in the host subscription for the connector\'s resources.')
@minLength(1)
@maxLength(90)
param hostResourceGroupName string = 'complytrain-connector'

@description('After starting an Azure Policy evaluation scan for "Re-evaluate now", how long the connector waits before it reads and reports.')
@minValue(60)
@maxValue(3600)
param recheckWaitSeconds int = 900

@description('How long the connector\'s logs are kept, in days.')
@minValue(30)
@maxValue(730)
param logRetentionInDays int = 90

@description('Whether the connector may start Azure Policy evaluation scans for "Re-evaluate now". Without it, a re-check reports the latest results Azure already has.')
param allowPolicyEvaluation bool = true

@description('The Function App package. The default is this release\'s; change it only to run a build of your own.')
// The release is published in Azure's public cloud, which is the only one the connector supports.
#disable-next-line no-hardcoded-env-urls
param packageUri string = 'https://complytrainconnectors.blob.core.windows.net/azure/1.0.0/released-package.zip'

// One install per resource group: the names below are derived from it, so a second deployment updates the first.
var installId = uniqueString(hostSubscriptionId, hostResourceGroupName)

module hostGroup 'modules/resource-group.bicep' = {
  name: 'complytrain-connector-group-${installId}'
  scope: subscription(hostSubscriptionId)
  params: {
    name: hostResourceGroupName
    location: location
  }
}

module host 'modules/host.bicep' = {
  name: 'complytrain-connector-host-${installId}'
  scope: resourceGroup(hostSubscriptionId, hostResourceGroupName)
  dependsOn: [
    hostGroup
  ]
  params: {
    location: location
    apiUrl: apiUrl
    producerCode: producerCode
    enrollmentToken: enrollmentToken
    triggerMode: triggerMode
    managementGroupId: managementGroupId
    subscriptionIds: subscriptionIds
    recheckWaitSeconds: recheckWaitSeconds
    logRetentionInDays: logRetentionInDays
    allowPolicyEvaluation: allowPolicyEvaluation
    packageUri: packageUri
  }
}

module readAccess 'modules/read-access.bicep' = {
  name: 'complytrain-connector-read-access-${installId}'
  scope: managementGroup(managementGroupId)
  params: {
    principalId: host.outputs.principalId
    installId: installId
    allowPolicyEvaluation: allowPolicyEvaluation
  }
}

@description('The fingerprint of the signing secret the connector received at enrollment. ComplyTrain shows the same fingerprint on the producer.')
output secretFingerprint string = host.outputs.secretFingerprint

@description('The Function App that runs the connector. Its logs are in the Application Insights resource next to it.')
output functionAppName string = host.outputs.functionAppName
