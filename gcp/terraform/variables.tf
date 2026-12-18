# ComplyTrain's Connect Google Cloud step fills in the first three.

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
  description = "The single-use token from ComplyTrain's Connect Google Cloud step. The connector exchanges it once for its signing secret, which it keeps in the module's Secret Manager secret. Write-only: it is never stored in the Terraform state."
  type        = string
  sensitive   = true
  nullable    = false

  validation {
    condition     = can(regex("^ctet_[A-Za-z0-9_-]{43}$", var.enrollment_token))
    error_message = "enrollment_token must be ctet_ followed by 43 characters, as ComplyTrain shows it."
  }
}

variable "trigger_mode" {
  description = "How \"Re-evaluate now\" reaches the connector. poll: the connector asks ComplyTrain for work every minute and needs no inbound endpoint. webhook: ComplyTrain calls a Cloud Run service, verified by signature, and the connector asks for work every 15 minutes as well."
  type        = string
  default     = "poll"
  nullable    = false

  validation {
    condition     = contains(["poll", "webhook"], var.trigger_mode)
    error_message = "trigger_mode must be poll or webhook."
  }
}

variable "organization_id" {
  description = "The numeric organisation id. Without folder_ids and project_ids the connector reads the whole organisation, and ComplyTrain knows the install by this id. May be left out when folder_ids or project_ids are given; ComplyTrain then knows the install by project_id."
  type        = string
  default     = null

  validation {
    condition     = var.organization_id == null || can(regex("^[1-9][0-9]{0,19}$", var.organization_id))
    error_message = "organization_id must be the numeric organisation id, e.g. 595779152576."
  }

  validation {
    condition     = var.organization_id != null || length(var.folder_ids) > 0 || length(var.project_ids) > 0
    error_message = "Give organization_id, or folder_ids or project_ids: the connector must have something to read."
  }
}

variable "folder_ids" {
  description = "Numeric folder ids; the connector reads the projects under them. Given together with project_ids, it reads both."
  type        = list(string)
  default     = []
  nullable    = false

  validation {
    condition     = alltrue([for id in var.folder_ids : can(regex("^[1-9][0-9]{0,19}$", id))])
    error_message = "Each folder_ids entry must be a numeric folder id, e.g. 1032183397765."
  }
}

variable "project_ids" {
  description = "Project IDs (not numbers) the connector reads. Given together with folder_ids, it reads both."
  type        = list(string)
  default     = []
  nullable    = false

  validation {
    condition     = alltrue([for id in var.project_ids : can(regex("^[a-z][a-z0-9-]{4,28}[a-z0-9]$", id))])
    error_message = "Each project_ids entry must be a project ID such as acme-prod: 6 to 30 lowercase letters, digits and hyphens, starting with a letter."
  }
}

variable "scc_activation" {
  description = "How Security Command Center is activated where the connector reads: organization or project. Required when only project_ids is given; an install that names organization_id or folder_ids reads an organization-level activation, so leave it out or set organization there. Some detectors exist only for an organization-level activation, and the connector reports their controls as not assessed under a project-level one."
  type        = string
  default     = null

  validation {
    condition     = var.scc_activation == null || contains(["organization", "project"], coalesce(var.scc_activation, "organization"))
    error_message = "scc_activation must be organization or project."
  }

  validation {
    condition     = var.scc_activation != null || var.organization_id != null || length(var.folder_ids) > 0
    error_message = "Set scc_activation to organization or project: with only project_ids, the connector cannot tell how Security Command Center is activated, and some detectors exist only for an organization-level activation."
  }

  validation {
    condition     = var.scc_activation != "project" || (var.organization_id == null && length(var.folder_ids) == 0)
    error_message = "scc_activation = \"project\" cannot be used with organization_id or folder_ids: a project-level activation has no organisation or folder scope."
  }
}

variable "parent_has_standard_legacy" {
  description = "With scc_activation = project: whether the projects' parent organisation has the Security Command Center Standard-legacy tier. Google reports some detectors for project-level Premium activations only then, and no API says which tier the organisation has, so the connector reports those controls as not assessed unless this is true."
  type        = bool
  default     = false
  nullable    = false

  validation {
    condition     = !var.parent_has_standard_legacy || var.scc_activation == "project"
    error_message = "parent_has_standard_legacy applies only with scc_activation = \"project\"."
  }
}

variable "project_id" {
  description = "The host project: the connector's job, service, secret, Firestore database and service accounts are created here, and its APIs are enabled here."
  type        = string
  nullable    = false

  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{4,28}[a-z0-9]$", var.project_id))
    error_message = "project_id must be a project ID such as acme-security."
  }
}

variable "region" {
  description = "The region of the connector's job, service, scheduler job and secret, e.g. europe-west3."
  type        = string
  nullable    = false

  validation {
    condition     = can(regex("^[a-z]+-[a-z]+[0-9]+$", var.region))
    error_message = "region must be a Google Cloud region such as europe-west3."
  }
}

# ---------------------------------------------------------------- internal, with defaults

variable "image" {
  description = "The connector image. The default is this release's image; set it to a copy in your own Artifact Registry if your organisation policy restricts image sources (see the README)."
  type        = string
  default     = "ghcr.io/skylen-corp/complytrain-gcp-connector:1.0.0"
  nullable    = false

  validation {
    condition     = can(regex("^[a-z0-9.-]+(:[0-9]+)?/[a-z0-9._/-]+(:[A-Za-z0-9._-]+|@sha256:[0-9a-f]{64})$", var.image))
    error_message = "image must name a registry, a repository and a tag or digest, e.g. europe-west3-docker.pkg.dev/acme-security/connectors/complytrain-gcp-connector:1.0.0."
  }
}

variable "findings_location" {
  description = "Where Security Command Center keeps your findings: global, or your data residency location (eu, us or me-central2)."
  type        = string
  default     = "global"
  nullable    = false

  validation {
    condition     = contains(["global", "eu", "us", "me-central2"], var.findings_location)
    error_message = "findings_location must be global, eu, us or me-central2."
  }
}

variable "firestore_location" {
  description = "The location of the connector's Firestore database. Defaults to region."
  type        = string
  default     = null

  validation {
    condition     = var.firestore_location == null || can(regex("^[a-z0-9-]+$", var.firestore_location))
    error_message = "firestore_location must be a Firestore location such as europe-west3 or eur3."
  }
}

variable "task_timeout_seconds" {
  description = "How long one run of the worker job may take, in seconds. A run with work left starts the next run itself."
  type        = number
  default     = 900
  nullable    = false

  validation {
    condition     = var.task_timeout_seconds == floor(var.task_timeout_seconds) && var.task_timeout_seconds >= 600 && var.task_timeout_seconds <= 3600
    error_message = "task_timeout_seconds must be a whole number from 600 to 3600."
  }
}
