terraform {
  # 1.11 brings write-only arguments, which keep the enrollment token out of the Terraform state.
  required_version = ">= 1.11.0, < 2.0.0"

  required_providers {
    # A module states the range it is tested with; the root module's lock file pins the exact build.
    azurerm = {
      source  = "hashicorp/azurerm"
      version = ">= 5.16.0, < 6.0.0"
    }
    # For the two resources azurerm does not model: the Key Vault secret written through Azure
    # Resource Manager, and the Flex Consumption package deployment from a URL.
    azapi = {
      source  = "Azure/azapi"
      version = ">= 2.14.0, < 3.0.0"
    }
  }
}
