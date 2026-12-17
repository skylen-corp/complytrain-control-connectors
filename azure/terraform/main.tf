# The ComplyTrain control connector for Azure, installed with Terraform. It creates the same resources,
# with the same permissions, as the Bicep template (template/connector.bicep); the test
# test/terraform-drift.test.ts fails when the two drift apart.
#
# The connector runs in the azurerm provider's subscription and reads the management group
# var.management_group_id. Whoever applies needs Owner (or Contributor and User Access
# Administrator) on that subscription and User Access Administrator on the management group.

data "azurerm_client_config" "current" {}

locals {
  tenant_id       = data.azurerm_client_config.current.tenant_id
  subscription_id = data.azurerm_client_config.current.subscription_id

  # One install per resource group: the names are derived from it, so applying again updates the install.
  install_id = substr(sha256("${local.subscription_id}/${var.resource_group_name}"), 0, 13)

  function_app_name    = "ct-connector-${local.install_id}"
  storage_account_name = "ctconnector${local.install_id}"
  key_vault_name       = "ct-kv-${local.install_id}"
  state_table_name     = "connectorstate"
  work_queue_name      = "connector-work"

  management_group_scope = "/providers/Microsoft.Management/managementGroups/${var.management_group_id}"

  # Changes with every new token, so applying one writes it into the vault and enrolls again. A
  # 48-bit prefix of the token's hash identifies the token without revealing it.
  token_version = parseint(substr(sha256(var.enrollment_token), 0, 12), 16)
}

resource "azurerm_resource_group" "connector" {
  name     = var.resource_group_name
  location = var.location
}

# ---------------------------------------------------------------- monitoring

resource "azurerm_log_analytics_workspace" "connector" {
  name                = local.function_app_name
  resource_group_name = azurerm_resource_group.connector.name
  location            = azurerm_resource_group.connector.location
  sku                 = "PerGB2018"
  retention_in_days   = var.log_retention_in_days
}

# Telemetry is accepted only from the Function App's identity, not from anyone holding the connection string.
resource "azurerm_application_insights" "connector" {
  name                         = local.function_app_name
  resource_group_name          = azurerm_resource_group.connector.name
  location                     = azurerm_resource_group.connector.location
  application_type             = "web"
  workspace_id                 = azurerm_log_analytics_workspace.connector.id
  local_authentication_enabled = false
}

# ---------------------------------------------------------------- storage

# The Function App reaches its storage with its identity only, so shared keys are switched off.
resource "azurerm_storage_account" "connector" {
  #checkov:skip=CKV_AZURE_33:Queue logging (classic storage analytics) needs shared-key access, which this account refuses; the Function App's own telemetry records every queue operation it makes.
  #checkov:skip=CKV_AZURE_35:The Flex Consumption plan reaches its storage over the public endpoint unless the app is joined to a virtual network, which this connector does not need; only Microsoft Entra-authorized requests are accepted.
  #checkov:skip=CKV_AZURE_43:The name is "ctconnector" and a 13-character hex install id: 24 lowercase letters and digits, within the naming rules; checkov cannot evaluate the interpolation.
  #checkov:skip=CKV_AZURE_59:As CKV_AZURE_35: the public endpoint stays reachable, and shared keys are off so only the app's identity is authorized.
  #checkov:skip=CKV_AZURE_206:The account holds a lease, nonces, waiting re-checks and the deployed package, all of which the connector or the next deployment recreates; zone or geo replication would protect nothing.
  #checkov:skip=CKV2_AZURE_1:Customer-managed keys would add a key vault key and its rotation for data that expires within hours; Microsoft-managed encryption at rest applies.
  #checkov:skip=CKV2_AZURE_33:A private endpoint needs a virtual network the connector does not otherwise need; see CKV_AZURE_35.
  #checkov:skip=CKV2_AZURE_38:Soft delete protects blobs that matter; the only blob is the deployed package, which the next deployment writes again.
  #checkov:skip=CKV2_AZURE_40:Shared-key access is already disabled (shared_access_key_enabled = false); checkov does not read that setting for this check.
  #checkov:skip=CKV2_AZURE_41:No SAS tokens are issued: shared-key access, which SAS depends on, is disabled.
  name                             = local.storage_account_name
  resource_group_name              = azurerm_resource_group.connector.name
  location                         = azurerm_resource_group.connector.location
  account_kind                     = "StorageV2"
  account_tier                     = "Standard"
  account_replication_type         = "LRS"
  access_tier                      = "Hot"
  allow_nested_items_to_be_public  = false
  cross_tenant_replication_enabled = false
  shared_access_key_enabled        = false
  default_to_oauth_authentication  = true
  min_tls_version                  = "TLS1_2"
  https_traffic_only_enabled       = true
  public_network_access            = "Enabled"

  network_rules {
    default_action = "Allow"
    bypass         = ["AzureServices"]
  }
}

# Flex Consumption keeps the deployed package here.
resource "azurerm_storage_container" "deployment" {
  #checkov:skip=CKV2_AZURE_21:Blob read logging needs classic storage analytics, which needs shared-key access; the account refuses shared keys.
  name                  = "app-package"
  storage_account_id    = azurerm_storage_account.connector.id
  container_access_type = "private"
}

# The worker's lease, trigger nonces and the re-checks waiting for a fresh evaluation.
resource "azurerm_storage_table" "state" {
  #checkov:skip=CKV2_AZURE_20:Table read logging needs classic storage analytics, which needs shared-key access; the account refuses shared keys.
  name               = local.state_table_name
  storage_account_id = azurerm_storage_account.connector.id
}

# Accepted triggers and the worker's own wake-ups, which stay invisible until they are due.
resource "azurerm_storage_queue" "work" {
  name               = local.work_queue_name
  storage_account_id = azurerm_storage_account.connector.id
}

# ---------------------------------------------------------------- key vault

# Access by Azure RBAC only. Purge protection stays off so an uninstall can remove the vault
# completely, and soft-deleted vaults are kept for the shortest time Azure allows.
resource "azurerm_key_vault" "connector" {
  #checkov:skip=CKV_AZURE_42:Soft delete is on (7 days); checkov counts recoverability only with purge protection, which stays off so an uninstall can remove the vault.
  #checkov:skip=CKV_AZURE_110:Purge protection would keep a deleted vault's name and contents for up to 90 days after an uninstall; the vault holds one signing secret that ComplyTrain can revoke and reissue.
  #checkov:skip=CKV_AZURE_109:The Flex Consumption app reaches the vault over its public endpoint unless joined to a virtual network, which this connector does not need; only the app's identity is authorized (RBAC).
  #checkov:skip=CKV_AZURE_189:As CKV_AZURE_109: public network access stays enabled, and access is authorized by RBAC.
  #checkov:skip=CKV2_AZURE_32:A private endpoint needs a virtual network the connector does not otherwise need; see CKV_AZURE_109.
  name                          = local.key_vault_name
  resource_group_name           = azurerm_resource_group.connector.name
  location                      = azurerm_resource_group.connector.location
  tenant_id                     = local.tenant_id
  sku_name                      = "standard"
  rbac_authorization_enabled    = true
  soft_delete_retention_days    = 7
  purge_protection_enabled      = false
  public_network_access_enabled = true

  network_acls {
    default_action = "Allow"
    bypass         = "AzureServices"
  }
}

# Written through Azure Resource Manager, so whoever applies needs no access to the vault's contents.
# The token is write-only: Terraform sends it to Azure and keeps nothing of it but local.token_version.
# The connector keeps its signing secret in a secret of its own, which this module never touches.
resource "azapi_resource" "enrollment_token" {
  type      = "Microsoft.KeyVault/vaults/secrets@2024-11-01"
  name      = "enrollment-token"
  parent_id = azurerm_key_vault.connector.id

  body = {
    properties = {
      contentType = "text/plain"
    }
  }
  sensitive_body = {
    properties = {
      value = var.enrollment_token
    }
  }
  sensitive_body_version = {
    "properties.value" = tostring(local.token_version)
  }
}

# Every read of the signing secret is recorded.
resource "azurerm_monitor_diagnostic_setting" "vault_audit" {
  name                       = "audit"
  target_resource_id         = azurerm_key_vault.connector.id
  log_analytics_workspace_id = azurerm_log_analytics_workspace.connector.id

  enabled_log {
    category_group = "audit"
  }
}
