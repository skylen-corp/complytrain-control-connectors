# ---------------------------------------------------------------- function app

resource "azurerm_service_plan" "connector" {
  #checkov:skip=CKV_AZURE_225:Zone redundancy is not offered for Flex Consumption in every region a customer may choose; a zone outage delays checks by minutes, since work waits in the queue and ComplyTrain's schedule.
  #checkov:skip=CKV_AZURE_212:Flex Consumption scales from zero and has no fixed worker count; failover is the platform's scaling across instances.
  name                = local.function_app_name
  resource_group_name = azurerm_resource_group.connector.name
  location            = azurerm_resource_group.connector.location
  os_type             = "Linux"
  sku_name            = "FC1"
}

resource "azurerm_function_app_flex_consumption" "connector" {
  name                = local.function_app_name
  resource_group_name = azurerm_resource_group.connector.name
  location            = azurerm_resource_group.connector.location
  service_plan_id     = azurerm_service_plan.connector.id

  storage_container_type      = "blobContainer"
  storage_container_endpoint  = "${azurerm_storage_account.connector.primary_blob_endpoint}${azurerm_storage_container.deployment.name}"
  storage_authentication_type = "SystemAssignedIdentity"
  runtime_name                = "node"
  runtime_version             = "24"
  # Runs never overlap (the worker holds a lease), so a few instances cover triggers arriving together.
  maximum_instance_count = 10
  instance_memory_in_mb  = 512

  https_only                    = true
  public_network_access_enabled = true
  # Deployment goes through Azure Resource Manager and the app's identity; nobody needs a publishing password.
  webdeploy_publish_basic_authentication_enabled = false

  identity {
    type = "SystemAssigned"
  }

  site_config {
    minimum_tls_version                    = "1.2"
    http2_enabled                          = true
    application_insights_connection_string = azurerm_application_insights.connector.connection_string
  }

  app_settings = {
    AzureWebJobsStorage__accountName          = azurerm_storage_account.connector.name
    APPLICATIONINSIGHTS_AUTHENTICATION_STRING = "Authorization=AAD"
    COMPLYTRAIN_API_URL                       = var.api_url
    COMPLYTRAIN_PRODUCER_CODE                 = var.producer_code
    TRIGGER_MODE                              = var.trigger_mode
    # Every minute in poll mode; every 15 minutes in webhook mode, as the sweep for a trigger that never arrived.
    TICK_SCHEDULE               = var.trigger_mode == "poll" ? "0 */1 * * * *" : "0 */15 * * * *"
    INSTALLED_WITH              = "terraform"
    POLICY_EVALUATION           = var.allow_policy_evaluation ? "enabled" : "disabled"
    SCOPE_MANAGEMENT_GROUP_ID   = var.management_group_id
    SCOPE_SUBSCRIPTION_IDS      = join(",", var.subscription_ids)
    COMPLYTRAIN_AZURE_TENANT_ID = local.tenant_id
    KEY_VAULT_URL               = azurerm_key_vault.connector.vault_uri
    STORAGE_TABLE_ENDPOINT      = azurerm_storage_account.connector.primary_table_endpoint
    STORAGE_QUEUE_ENDPOINT      = azurerm_storage_account.connector.primary_queue_endpoint
    STATE_TABLE                 = azurerm_storage_table.state.name
    WORK_QUEUE                  = azurerm_storage_queue.work.name
    RECHECK_WAIT_SECONDS        = tostring(var.recheck_wait_seconds)
  }
}

resource "azurerm_role_assignment" "blob_data_owner" {
  scope              = azurerm_storage_account.connector.id
  role_definition_id = "/subscriptions/${local.subscription_id}/providers/Microsoft.Authorization/roleDefinitions/b7e6dc6d-f1e8-4753-8033-0f276bb0955b"
  principal_id       = azurerm_function_app_flex_consumption.connector.identity[0].principal_id
  principal_type     = "ServicePrincipal"
}

resource "azurerm_role_assignment" "queue_data_contributor" {
  scope              = azurerm_storage_account.connector.id
  role_definition_id = "/subscriptions/${local.subscription_id}/providers/Microsoft.Authorization/roleDefinitions/974c5e8b-45b9-4653-ba55-5f855dd0fb88"
  principal_id       = azurerm_function_app_flex_consumption.connector.identity[0].principal_id
  principal_type     = "ServicePrincipal"
}

resource "azurerm_role_assignment" "table_data_contributor" {
  scope              = azurerm_storage_account.connector.id
  role_definition_id = "/subscriptions/${local.subscription_id}/providers/Microsoft.Authorization/roleDefinitions/0a9a7e1f-b9d0-4cc4-a60d-0319b160aaa3"
  principal_id       = azurerm_function_app_flex_consumption.connector.identity[0].principal_id
  principal_type     = "ServicePrincipal"
}

# Reads the enrollment token, and writes and reads the connector's own credentials.
resource "azurerm_role_assignment" "secrets_officer" {
  scope              = azurerm_key_vault.connector.id
  role_definition_id = "/subscriptions/${local.subscription_id}/providers/Microsoft.Authorization/roleDefinitions/b86a8fe4-44ce-4948-aee5-eccb2c155cd7"
  principal_id       = azurerm_function_app_flex_consumption.connector.identity[0].principal_id
  principal_type     = "ServicePrincipal"
}

resource "azurerm_role_assignment" "metrics_publisher" {
  scope              = azurerm_application_insights.connector.id
  role_definition_id = "/subscriptions/${local.subscription_id}/providers/Microsoft.Authorization/roleDefinitions/3913510d-42f4-4e42-8a64-420c390055eb"
  principal_id       = azurerm_function_app_flex_consumption.connector.identity[0].principal_id
  principal_type     = "ServicePrincipal"
}

# The package is fetched from package_uri and kept in the deployment container, which the app's
# identity owns. azurerm deploys only local files, so the same Resource Manager request the Bicep
# template makes is sent here; it is sent again when package_uri changes.
resource "azapi_resource_action" "code" {
  type        = "Microsoft.Web/sites/extensions@2024-11-01"
  resource_id = "${azurerm_function_app_flex_consumption.connector.id}/extensions/onedeploy"
  method      = "PUT"

  body = {
    properties = {
      packageUri  = var.package_uri
      remoteBuild = false
    }
  }

  depends_on = [azurerm_role_assignment.blob_data_owner]
}
