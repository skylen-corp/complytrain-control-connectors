# The same inputs as the CloudFormation template's parameters (template/connector.yaml), with the
# same constraints. ComplyTrain's Connect AWS step fills in the first four.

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
  description = "The single-use token from ComplyTrain's Connect AWS step. The connector exchanges it once for its signing secret, which it keeps in the module's Secrets Manager secret. Write-only: it is never stored in the Terraform state."
  type        = string
  sensitive   = true
  nullable    = false

  validation {
    condition     = can(regex("^ctet_[A-Za-z0-9_-]{43}$", var.enrollment_token))
    error_message = "enrollment_token must be ctet_ followed by 43 characters, as ComplyTrain shows it."
  }
}

variable "trigger_mode" {
  description = "How \"Re-evaluate now\" reaches the connector. poll: the connector asks ComplyTrain for work every minute and needs no inbound endpoint. webhook: ComplyTrain calls a Lambda Function URL, verified by signature, and the connector asks for work every 15 minutes as well."
  type        = string
  default     = "poll"
  nullable    = false

  validation {
    condition     = contains(["poll", "webhook"], var.trigger_mode)
    error_message = "trigger_mode must be poll or webhook."
  }
}

variable "organizational_unit_ids" {
  description = "ou-... or r-... ids; only accounts under them are read. Empty means the whole organisation. Needs this account to be able to read AWS Organizations (see the README)."
  type        = list(string)
  default     = []
  nullable    = false

  validation {
    condition     = alltrue([for id in var.organizational_unit_ids : can(regex("^(ou-[0-9a-z]{4,32}-[a-z0-9]{8,32}|r-[0-9a-z]{4,32})$", id))])
    error_message = "Each organizational_unit_ids entry must be an organisational unit id (ou-...) or a root id (r-...)."
  }
}

variable "account_ids" {
  description = "12-digit account ids; only these are read. Empty means every account in scope."
  type        = list(string)
  default     = []
  nullable    = false

  validation {
    condition     = alltrue([for id in var.account_ids : can(regex("^[0-9]{12}$", id))])
    error_message = "Each account_ids entry must be a 12-digit AWS account id."
  }
}

variable "regions" {
  description = "Regions whose findings are read, e.g. eu-central-1. Empty means every aggregated region."
  type        = list(string)
  default     = []
  nullable    = false

  validation {
    condition     = alltrue([for region in var.regions : can(regex("^[a-z]{2}(-[a-z]+)+-[0-9]+$", region))])
    error_message = "Each regions entry must be a region code such as eu-central-1."
  }
}

variable "security_hub" {
  description = "read: the connector reads Security Hub CSPM control findings, and Security Hub must be enabled where it is installed. off: it reads only AWS Assurance (set assurance_environment_arn and assurance_project), and Security Hub need not be enabled."
  type        = string
  default     = "read"
  nullable    = false

  validation {
    condition     = contains(["read", "off"], var.security_hub)
    error_message = "security_hub must be read or off."
  }

  validation {
    condition     = var.security_hub == "read" || var.assurance_environment_arn != ""
    error_message = "With security_hub off the connector reads only AWS Assurance, so set assurance_environment_arn and assurance_project."
  }
}

variable "assurance_environment_arn" {
  description = "The AWS Assurance environment, in this account, whose control results answer ComplyTrain's framework controls (NIST SP 800-53 first). Empty means the connector does not read Assurance. AWS bills Assurance per assessment."
  type        = string
  default     = ""
  nullable    = false

  validation {
    condition     = can(regex("^$|^arn:aws[a-z-]*:assurance:[a-z0-9-]+:[0-9]{12}:environment/[A-Za-z0-9-]+$", var.assurance_environment_arn))
    error_message = "assurance_environment_arn must be empty or an AWS Assurance environment ARN."
  }
}

variable "assurance_project" {
  description = "The project in that environment whose results are read. Set together with the environment."
  type        = string
  default     = ""
  nullable    = false

  validation {
    condition     = (var.assurance_project == "") == (var.assurance_environment_arn == "")
    error_message = "assurance_environment_arn and assurance_project are set together or both left empty."
  }
}

variable "recheck_wait_seconds" {
  description = "After asking AWS Config to evaluate a control again, or AWS Assurance to assess one again, how long the connector waits before it reads the result and reports."
  type        = number
  default     = 600
  nullable    = false

  validation {
    condition     = var.recheck_wait_seconds == floor(var.recheck_wait_seconds) && var.recheck_wait_seconds >= 60 && var.recheck_wait_seconds <= 3600
    error_message = "recheck_wait_seconds must be a whole number from 60 to 3600."
  }
}

variable "log_retention_in_days" {
  description = "How long the functions' logs are kept, in days."
  type        = number
  default     = 90
  nullable    = false

  validation {
    condition     = contains([1, 3, 5, 7, 14, 30, 60, 90, 120, 150, 180, 365, 400, 545, 731, 1096, 1827, 2192, 2557, 2922, 3288, 3653], var.log_retention_in_days)
    error_message = "log_retention_in_days must be one of the retention periods CloudWatch Logs offers: 1, 3, 5, 7, 14, 30, 60, 90, 120, 150, 180, 365, 400, 545, 731, 1096, 1827, 2192, 2557, 2922, 3288 or 3653."
  }
}
