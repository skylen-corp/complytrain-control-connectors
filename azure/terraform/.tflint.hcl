config {
  call_module_type = "none"
}

plugin "terraform" {
  enabled = true
  preset  = "all"
}

plugin "azurerm" {
  enabled = true
  version = "0.33.0"
  source  = "github.com/terraform-linters/tflint-ruleset-azurerm"
}

# The storage account, its table, queue and container, and the vault hold only state the connector
# recreates (a lease, nonces, waiting re-checks, the deployed package) and a signing secret that
# ComplyTrain reissues with a new token. `terraform destroy` is the documented uninstall, so it must
# not be blocked.
rule "azurerm_resources_missing_prevent_destroy" {
  enabled = false
}
