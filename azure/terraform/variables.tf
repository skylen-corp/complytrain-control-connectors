# The same inputs as the Bicep template's parameters (template/connector.bicep), with the same
# defaults. ComplyTrain's Connect Azure step fills in the first six. The host subscription is the
# azurerm provider's.

variable "api_url" {
  description = "Your organisation's ComplyTrain API origin, e.g. https://acme.api.complytrain.net"
  type        = string
  nullable    = false

  validation {
    condition     = can(regex("^https://[A-Za-z0-9.-]+(:[0-9]{1,5})?$", var.api_url))
    error_message = "api_url must be an https origin without a path, e.g. https://acme.api.complytrain.net."
  }
}

variable "producer_code" {
  description = "The producer ComplyTrain created for this connector."
  type        = string
  nullable    = false

  validation {
    condition     = can(regex("^[A-Za-z0-9][A-Za-z0-9._:-]{1,99}$", var.producer_code))
    error_message = "producer_code must be the producer code ComplyTrain shows: 2 to 100 letters, digits and . _ : -, starting with a letter or digit."
  }
}

variable "enrollment_token" {
  description = "The single-use token from ComplyTrain's Connect Azure step. The connector exchanges it once for its signing secret, which it keeps in the module's Key Vault. Write-only: it is never stored in the Terraform state."
  type        = string
  sensitive   = true
  nullable    = false

  validation {
    condition     = can(regex("^ctet_[A-Za-z0-9_-]{43}$", var.enrollment_token))
    error_message = "enrollment_token must be ctet_ followed by 43 characters, as ComplyTrain shows it."
  }
}

variable "trigger_mode" {
  description = "How \"Re-evaluate now\" reaches the connector. poll: the connector asks ComplyTrain for work every minute and needs no inbound endpoint. webhook: ComplyTrain calls the Function App, verified by signature, and the connector asks for work every 15 minutes as well."
  type        = string
  default     = "poll"
  nullable    = false

  validation {
    condition     = contains(["poll", "webhook"], var.trigger_mode)
    error_message = "trigger_mode must be poll or webhook."
  }
}

variable "management_group_id" {
  description = "The management group the connector reads, nested groups and subscriptions included. Its managed identity gets Reader and Security Reader there."
  type        = string
  nullable    = false

  validation {
    condition     = can(regex("^[A-Za-z0-9_().-]{0,89}[A-Za-z0-9_()-]$", var.management_group_id))
    error_message = "management_group_id must be a management group id (its name, not its display name)."
  }
}

variable "subscription_ids" {
  description = "Subscriptions in that management group to read. Empty reads all of them."
  type        = list(string)
  default     = []
  nullable    = false

  validation {
    condition     = alltrue([for id in var.subscription_ids : can(regex("^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$", id))])
    error_message = "Each subscription_ids entry must be a subscription id."
  }
}

variable "location" {
  description = "Where the connector's resources are created, e.g. westeurope."
  type        = string
  nullable    = false
}

variable "resource_group_name" {
  description = "The resource group the module creates in the provider's subscription for the connector's resources."
  type        = string
  default     = "complytrain-connector"
  nullable    = false

  validation {
    condition     = length(var.resource_group_name) >= 1 && length(var.resource_group_name) <= 90
    error_message = "resource_group_name must be 1 to 90 characters."
  }
}

variable "recheck_wait_seconds" {
  description = "After starting an Azure Policy evaluation scan for \"Re-evaluate now\", how long the connector waits before it reads and reports."
  type        = number
  default     = 900
  nullable    = false

  validation {
    condition     = var.recheck_wait_seconds == floor(var.recheck_wait_seconds) && var.recheck_wait_seconds >= 60 && var.recheck_wait_seconds <= 3600
    error_message = "recheck_wait_seconds must be a whole number from 60 to 3600."
  }
}

variable "log_retention_in_days" {
  description = "How long the connector's logs are kept, in days."
  type        = number
  default     = 90
  nullable    = false

  validation {
    condition     = var.log_retention_in_days == floor(var.log_retention_in_days) && var.log_retention_in_days >= 30 && var.log_retention_in_days <= 730
    error_message = "log_retention_in_days must be a whole number from 30 to 730."
  }
}

variable "allow_policy_evaluation" {
  description = "Whether the connector may start Azure Policy evaluation scans for \"Re-evaluate now\". Without it, a re-check reports the latest results Azure already has."
  type        = bool
  default     = true
  nullable    = false
}

variable "package_uri" {
  description = "The Function App package. The default is this release's; change it only to run a build of your own."
  type        = string
  default     = "https://complytrainconnectors.blob.core.windows.net/azure/1.0.0/released-package.zip"
  nullable    = false

  validation {
    condition     = can(regex("^https://", var.package_uri))
    error_message = "package_uri must be an https URL."
  }
}
