# ---------------------------------------------------------------- enrollment

# Enrolls at install, so a refused token, an unreachable ComplyTrain or a Security Command Center
# that cannot be read fails `terraform apply` with the reason. The worker job's run_execution_token
# starts the install step and waits for it; a Cloud Run execution cannot answer Terraform, so the
# step records its outcome in the connector's Firestore database (connector/install) and this file
# reads it back.
#
# A new install key starts the step. The key is the enrollment key (a new token, api_url,
# producer_code or trigger_mode) and, after a failed step, a suffix derived from that failure, so the
# next apply tries again: a refused token is refused again with the reason, and a step that ran out
# of time waiting for a grant or a lease gets another go. After a successful step the key stays as
# it is, and nothing runs again.

locals {
  firestore_record_url = "https://firestore.googleapis.com/v1/${local.database}/documents/connector/install"
  firestore_headers = {
    Authorization = "Bearer ${data.google_client_config.current.access_token}"
    Accept        = "application/json"
  }

  previous_found  = data.http.previous_install_record.status_code == 200
  previous_key    = local.previous_found ? try(jsondecode(data.http.previous_install_record.response_body).fields.installKey.stringValue, "") : ""
  previous_status = local.previous_found ? try(jsondecode(data.http.previous_install_record.response_body).fields.status.stringValue, "") : ""
  previous_at     = local.previous_found ? try(jsondecode(data.http.previous_install_record.response_body).fields.at.stringValue, "") : ""

  install_key = (
    !startswith(local.previous_key, local.enrollment_key) ? local.enrollment_key :
    local.previous_status == "enrolled" ? local.previous_key :
    "${local.enrollment_key}-${substr(sha256("${local.previous_key} ${local.previous_at}"), 0, 8)}"
  )
}

# The credentials of whoever runs Terraform, to read the install record.
data "google_client_config" "current" {}

# The record the previous install step left, read when Terraform plans (on the first install, once
# the database exists). Absent, or from another enrollment key, it does not count.
data "http" "previous_install_record" {
  url             = local.firestore_record_url
  request_headers = local.firestore_headers

  retry {
    attempts     = 3
    min_delay_ms = 1000
  }
}

# Role grants take a while to come into effect everywhere. The install step waits for them as well
# (up to six minutes) before it spends the token; this pause makes that wait short.
resource "time_sleep" "grants" {
  create_duration = "60s"

  depends_on = [
    google_organization_iam_member.findings_viewer,
    google_folder_iam_member.findings_viewer,
    google_project_iam_member.findings_viewer,
    google_secret_manager_secret_iam_member.worker_access,
    google_secret_manager_secret_iam_member.worker_add_version,
    google_secret_manager_secret_iam_member.receiver_access,
    google_project_iam_member.worker_state,
    google_project_iam_member.receiver_state,
    google_secret_manager_secret_version.enrollment_token,
    google_firestore_field.nonce_expiry,
  ]
}

# The install step's record. Read after the job, so after the step has run; on a later plan with no
# change it is read again and still holds this install's key.
data "http" "install_record" {
  url             = local.firestore_record_url
  request_headers = local.firestore_headers

  retry {
    attempts     = 3
    min_delay_ms = 1000
  }

  # One failed condition at a time: each holds when an earlier one already failed.
  lifecycle {
    postcondition {
      condition     = self.status_code == 200
      error_message = "The connector's install record could not be read: Firestore answered HTTP ${self.status_code}. On 403, the account running Terraform needs read access to the connector's Firestore database (roles/datastore.viewer on the host project). On 404, the install step recorded nothing: see the worker job's logs in Cloud Logging for why; to run the step again, replace the job: terraform apply -replace with this module's google_cloud_run_v2_job.worker."
    }
    postcondition {
      condition     = self.status_code != 200 || try(jsondecode(self.response_body).fields.installKey.stringValue, "") == local.install_key
      error_message = "The connector's install step did not record this apply's outcome. See the worker job's logs in Cloud Logging for why; to run the step again, replace the job: terraform apply -replace with this module's google_cloud_run_v2_job.worker."
    }
    postcondition {
      condition     = self.status_code != 200 || try(jsondecode(self.response_body).fields.installKey.stringValue, "") != local.install_key || try(jsondecode(self.response_body).fields.status.stringValue, "") == "enrolled"
      error_message = "The connector did not enroll. ${try(jsondecode(self.response_body).fields.reason.stringValue, "")}"
    }
  }

  depends_on = [google_cloud_run_v2_job.worker]
}

locals {
  install_record = jsondecode(data.http.install_record.response_body).fields
}
