# ---------------------------------------------------------------- read access

# What the connector's managed identity may do at the management group it reads. Reader lets
# Resource Graph and Azure Policy answer for every subscription below the group; Security Reader adds
# Defender for Cloud's assessments. Starting an Azure Policy evaluation scan needs one more action,
# which no built-in read-only role has, so a custom role grants only that.

resource "azurerm_role_assignment" "reader" {
  scope              = local.management_group_scope
  role_definition_id = "/providers/Microsoft.Authorization/roleDefinitions/acdd72a7-3385-48ef-bd42-f606fba81ae7"
  principal_id       = azurerm_function_app_flex_consumption.connector.identity[0].principal_id
  principal_type     = "ServicePrincipal"
  description        = "ComplyTrain control connector: reads resources and policy compliance."
}

resource "azurerm_role_assignment" "security_reader" {
  scope              = local.management_group_scope
  role_definition_id = "/providers/Microsoft.Authorization/roleDefinitions/39bc4728-0917-49c7-9d2c-d95423bc2eb4"
  principal_id       = azurerm_function_app_flex_consumption.connector.identity[0].principal_id
  principal_type     = "ServicePrincipal"
  description        = "ComplyTrain control connector: reads Defender for Cloud assessments."
}

# Role names are unique in the tenant, so each install's role carries its install id.
resource "azurerm_role_definition" "policy_evaluation" {
  count = var.allow_policy_evaluation ? 1 : 0

  role_definition_id = uuidv5("url", "${local.management_group_scope}/${local.install_id}/policy-evaluation")
  name               = "ComplyTrain connector policy evaluation ${local.install_id}"
  description        = "Starts Azure Policy evaluation scans, so the ComplyTrain connector can answer \"Re-evaluate now\" with fresh results."
  scope              = local.management_group_scope
  assignable_scopes  = [local.management_group_scope]

  permissions {
    actions     = ["Microsoft.PolicyInsights/policyStates/triggerEvaluation/action"]
    not_actions = []
  }
}

resource "azurerm_role_assignment" "policy_evaluation" {
  count = var.allow_policy_evaluation ? 1 : 0

  scope              = local.management_group_scope
  role_definition_id = azurerm_role_definition.policy_evaluation[0].role_definition_resource_id
  principal_id       = azurerm_function_app_flex_consumption.connector.identity[0].principal_id
  principal_type     = "ServicePrincipal"
  description        = "ComplyTrain control connector: starts Azure Policy evaluation scans for \"Re-evaluate now\"."
}
