# ---------------------------------------------------------------- enrollment

# Enrolls at install, so a refused token or an unreachable ComplyTrain fails `terraform apply` with
# the reason. The same script as the Bicep template's (template/enroll.sh) asks the Function App's
# enroll endpoint, which reads the token from the vault; the script runs without an identity and
# signs in to nothing.
#
# A new token, API address, producer code or trigger mode changes force_update_tag, which replaces
# the script and so runs it again. A run that failed is not recorded as done: the next apply runs it
# again and fails again until the cause is fixed.
resource "azurerm_resource_deployment_script_azure_cli" "enrollment" {
  name                = "complytrain-enrollment"
  resource_group_name = azurerm_resource_group.connector.name
  location            = azurerm_resource_group.connector.location
  version             = "2.89.1"
  force_update_tag    = sha256(jsonencode([local.token_version, var.api_url, var.producer_code, var.trigger_mode]))
  timeout             = "PT30M"
  retention_interval  = "PT1H"
  cleanup_preference  = "OnSuccess"
  script_content      = file("${path.module}/../template/enroll.sh")

  environment_variable {
    name  = "ENROLL_URL"
    value = "https://${azurerm_function_app_flex_consumption.connector.default_hostname}/api/enroll"
  }

  depends_on = [
    azapi_resource_action.code,
    azapi_resource.enrollment_token,
    azurerm_role_assignment.secrets_officer,
    azurerm_role_assignment.table_data_contributor,
    azurerm_role_assignment.queue_data_contributor,
  ]
}
