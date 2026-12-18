// What the connector's managed identity may do at the management group it reads.
//
// Reader lets Resource Graph and Azure Policy answer for every subscription below the group;
// Security Reader adds Defender for Cloud's assessments. Starting an Azure Policy evaluation scan
// needs one more action, which no built-in read-only role has, so a custom role grants only that.

targetScope = 'managementGroup'

param principalId string
param installId string
param allowPolicyEvaluation bool

var readerRoleId = 'acdd72a7-3385-48ef-bd42-f606fba81ae7'
var securityReaderRoleId = '39bc4728-0917-49c7-9d2c-d95423bc2eb4'

resource reader 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(managementGroup().id, principalId, readerRoleId)
  properties: {
    roleDefinitionId: tenantResourceId('Microsoft.Authorization/roleDefinitions', readerRoleId)
    principalId: principalId
    principalType: 'ServicePrincipal'
    description: 'ComplyTrain control connector: reads resources and policy compliance.'
  }
}

resource securityReader 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(managementGroup().id, principalId, securityReaderRoleId)
  properties: {
    roleDefinitionId: tenantResourceId('Microsoft.Authorization/roleDefinitions', securityReaderRoleId)
    principalId: principalId
    principalType: 'ServicePrincipal'
    description: 'ComplyTrain control connector: reads Defender for Cloud assessments.'
  }
}

// Role names are unique in the tenant, so each install's role carries its install id.
resource policyEvaluationRole 'Microsoft.Authorization/roleDefinitions@2022-04-01' = if (allowPolicyEvaluation) {
  name: guid(managementGroup().id, installId, 'policy-evaluation')
  properties: {
    roleName: 'ComplyTrain connector policy evaluation ${installId}'
    description: 'Starts Azure Policy evaluation scans, so the ComplyTrain connector can answer "Re-evaluate now" with fresh results.'
    type: 'CustomRole'
    permissions: [
      {
        actions: [
          'Microsoft.PolicyInsights/policyStates/triggerEvaluation/action'
        ]
        notActions: []
      }
    ]
    assignableScopes: [
      managementGroup().id
    ]
  }
}

resource policyEvaluation 'Microsoft.Authorization/roleAssignments@2022-04-01' = if (allowPolicyEvaluation) {
  name: guid(managementGroup().id, principalId, 'policy-evaluation')
  properties: {
    roleDefinitionId: policyEvaluationRole.id
    principalId: principalId
    principalType: 'ServicePrincipal'
    description: 'ComplyTrain control connector: starts Azure Policy evaluation scans for "Re-evaluate now".'
  }
}
