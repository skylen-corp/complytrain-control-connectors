# The ComplyTrain control connector for Google Cloud. A Cloud Run job reads Security Command Center
# findings and reports them to ComplyTrain; Cloud Scheduler starts it, and in webhook mode a Cloud
# Run service starts it when ComplyTrain asks. It holds no Google credentials of its own: it runs as
# a service account this module creates, granted read access to findings at the roots it reads.

# Unique to this install. It names the resources, so two installs can share a project.
resource "random_id" "install" {
  byte_length = 3
}

locals {
  install_id = random_id.install.hex
  webhook    = var.trigger_mode == "webhook"

  worker_job_name = "complytrain-worker-${local.install_id}"
  worker_job      = "projects/${var.project_id}/locations/${var.region}/jobs/${local.worker_job_name}"
  secret_name     = "projects/${var.project_id}/secrets/${google_secret_manager_secret.connector.secret_id}"
  database        = "projects/${var.project_id}/databases/${google_firestore_database.state.name}"

  # The roots whose findings are read: the folders and projects listed, or else the organisation.
  read_organization = length(var.folder_ids) == 0 && length(var.project_ids) == 0

  # An install naming the organisation or folders reads an organization-level activation; one of
  # listed projects only says which it is (validated in variables.tf).
  scc_activation = coalesce(var.scc_activation, "organization")

  # Granted at each root: the findings, whether each detector is in effect, and the resources it
  # examines, which are what the connector counts.
  read_roles = ["roles/securitycenter.findingsViewer", "roles/securitycentermanagement.viewer", "roles/cloudasset.viewer"]

  # Changes with every new token, so applying one writes it into the secret and enrolls again. A
  # 48-bit prefix of the token's hash identifies the token without revealing it.
  token_version = nonsensitive(parseint(substr(sha256(var.enrollment_token), 0, 12), 16))

  # What the install step enrolls with. The install key (enrollment.tf) starts with it. The 64-bit
  # prefix of a hash that covers a single-use token reveals nothing of it.
  enrollment_key = nonsensitive(substr(sha256(join("\n", [var.enrollment_token, var.api_url, var.producer_code, var.trigger_mode])), 0, 16))

  apis = toset([
    "cloudasset.googleapis.com",
    "cloudresourcemanager.googleapis.com",
    "cloudscheduler.googleapis.com",
    "firestore.googleapis.com",
    "iam.googleapis.com",
    "run.googleapis.com",
    "secretmanager.googleapis.com",
    "securitycenter.googleapis.com",
    "securitycentermanagement.googleapis.com",
  ])
}

# ---------------------------------------------------------------- APIs

# Enabled in the host project, whose quota the connector's calls use. Left enabled on destroy: other
# workloads in the project may use them.
resource "google_project_service" "connector" {
  for_each = local.apis

  project            = var.project_id
  service            = each.value
  disable_on_destroy = false
}

# ---------------------------------------------------------------- identities

resource "google_service_account" "worker" {
  project      = var.project_id
  account_id   = "complytrain-w-${local.install_id}"
  display_name = "ComplyTrain connector worker"
  description  = "Reads Security Command Center findings and the resources they cover, and reports them to ComplyTrain. Writes only its own secret and Firestore database."

  depends_on = [google_project_service.connector]
}

resource "google_service_account" "receiver" {
  count = local.webhook ? 1 : 0

  project      = var.project_id
  account_id   = "complytrain-r-${local.install_id}"
  display_name = "ComplyTrain connector trigger receiver"
  description  = "Verifies ComplyTrain's signed triggers and starts the worker job."

  depends_on = [google_project_service.connector]
}

# ---------------------------------------------------------------- read access at the roots

resource "google_organization_iam_member" "findings_viewer" {
  for_each = local.read_organization ? toset(local.read_roles) : toset([])

  org_id = var.organization_id
  role   = each.value
  member = google_service_account.worker.member
}

resource "google_folder_iam_member" "findings_viewer" {
  for_each = {
    for pair in setproduct(var.folder_ids, local.read_roles) :
    "${pair[0]} ${pair[1]}" => { folder = pair[0], role = pair[1] }
  }

  folder = "folders/${each.value.folder}"
  role   = each.value.role
  member = google_service_account.worker.member
}

resource "google_project_iam_member" "findings_viewer" {
  for_each = {
    for pair in setproduct(var.project_ids, local.read_roles) :
    "${pair[0]} ${pair[1]}" => { project = pair[0], role = pair[1] }
  }

  project = each.value.project
  role    = each.value.role
  member  = google_service_account.worker.member
}

# ---------------------------------------------------------------- state

resource "google_secret_manager_secret" "connector" {
  project   = var.project_id
  secret_id = "complytrain-connector-${local.install_id}"

  # Kept in the connector's region only.
  replication {
    user_managed {
      replicas {
        location = var.region
      }
    }
  }

  depends_on = [google_project_service.connector]
}

# Holds only the token until the install step adds a version with the credentials. The token is
# write-only: Terraform sends it to Secret Manager and keeps nothing of it but local.token_version.
resource "google_secret_manager_secret_version" "enrollment_token" {
  secret                 = google_secret_manager_secret.connector.id
  secret_data_wo         = jsonencode({ enrollmentToken = var.enrollment_token })
  secret_data_wo_version = local.token_version
}

resource "google_firestore_database" "state" {
  project     = var.project_id
  name        = "complytrain-${local.install_id}"
  location_id = coalesce(var.firestore_location, var.region)
  type        = "FIRESTORE_NATIVE"

  # The database holds only the run lease, recent trigger nonces and the install record.
  delete_protection_state = "DELETE_PROTECTION_DISABLED"
  deletion_policy         = "DELETE"

  depends_on = [google_project_service.connector]
}

# Trigger nonces expire on their own once their five-minute window has passed.
resource "google_firestore_field" "nonce_expiry" {
  project    = var.project_id
  database   = google_firestore_database.state.name
  collection = "nonces"
  field      = "expiresAt"

  ttl_config {}

  # The field is never queried: no single-field index.
  index_config {}
}
