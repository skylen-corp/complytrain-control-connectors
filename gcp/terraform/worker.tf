# ---------------------------------------------------------------- worker

# The worker's own secret: read the token or the credentials, and add the version that replaces them.
resource "google_secret_manager_secret_iam_member" "worker_access" {
  project   = var.project_id
  secret_id = google_secret_manager_secret.connector.secret_id
  role      = "roles/secretmanager.secretAccessor"
  member    = google_service_account.worker.member
}

resource "google_secret_manager_secret_iam_member" "worker_add_version" {
  project   = var.project_id
  secret_id = google_secret_manager_secret.connector.secret_id
  role      = "roles/secretmanager.secretVersionAdder"
  member    = google_service_account.worker.member
}

# The worker's own Firestore database only, by an IAM condition on the database's name.
resource "google_project_iam_member" "worker_state" {
  project = var.project_id
  role    = "roles/datastore.user"
  member  = google_service_account.worker.member

  condition {
    title       = "complytrain-${local.install_id}-state"
    description = "Only the ComplyTrain connector's own Firestore database."
    expression  = "resource.name == \"${local.database}\""
  }
}

resource "google_cloud_run_v2_job" "worker" {
  project             = var.project_id
  name                = local.worker_job_name
  location            = var.region
  deletion_protection = false

  # The install step: creating or updating the job with a new key starts one execution with the
  # job's own arguments (worker enroll), and the apply waits until it has completed. The step records
  # its outcome for data.http.install_record, which fails the apply with ComplyTrain's reason.
  run_execution_token = local.install_key

  template {
    task_count = 1

    template {
      service_account = google_service_account.worker.email
      timeout         = "${var.task_timeout_seconds}s"
      # A failed run is not retried: the next tick starts a new one.
      max_retries = 0

      containers {
        image = var.image
        # The scheduler and the receiver start runs with their own arguments (worker tick, worker
        # trigger); the worker itself starts worker rerun.
        args = ["worker", "enroll"]

        resources {
          limits = {
            cpu    = "1"
            memory = "512Mi"
          }
        }

        env {
          name  = "COMPLYTRAIN_API_URL"
          value = var.api_url
        }
        env {
          name  = "COMPLYTRAIN_PRODUCER_CODE"
          value = var.producer_code
        }
        env {
          name  = "TRIGGER_MODE"
          value = var.trigger_mode
        }
        env {
          name  = "TRIGGER_URL"
          value = local.webhook ? google_cloud_run_v2_service.receiver[0].uri : ""
        }
        env {
          name  = "SCOPE_ORGANIZATION_ID"
          value = var.organization_id == null ? "" : var.organization_id
        }
        env {
          name  = "SCOPE_FOLDER_IDS"
          value = join(",", var.folder_ids)
        }
        env {
          name  = "SCOPE_PROJECT_IDS"
          value = join(",", var.project_ids)
        }
        env {
          name  = "SCC_ACTIVATION"
          value = local.scc_activation
        }
        env {
          name  = "PARENT_HAS_STANDARD_LEGACY"
          value = tostring(var.parent_has_standard_legacy)
        }
        env {
          name  = "HOST_PROJECT_ID"
          value = var.project_id
        }
        env {
          name  = "SECRET_NAME"
          value = local.secret_name
        }
        env {
          name  = "FIRESTORE_DATABASE"
          value = local.database
        }
        env {
          name  = "WORKER_JOB"
          value = local.worker_job
        }
        env {
          name  = "TASK_TIMEOUT_SECONDS"
          value = tostring(var.task_timeout_seconds)
        }
        env {
          name  = "FINDINGS_LOCATION"
          value = var.findings_location
        }
        env {
          name  = "INSTALL_KEY"
          value = local.install_key
        }
      }
    }
  }

  depends_on = [time_sleep.grants]
}

# The worker starts a run of itself when work is left over, and is the scheduler's identity.
resource "google_cloud_run_v2_job_iam_member" "worker_run" {
  project  = var.project_id
  location = var.region
  name     = google_cloud_run_v2_job.worker.name
  role     = "roles/run.jobsExecutorWithOverrides"
  member   = google_service_account.worker.member
}

# Every minute in poll mode; every 15 minutes in webhook mode, in case a trigger was lost.
resource "google_cloud_scheduler_job" "tick" {
  project          = var.project_id
  region           = var.region
  name             = "complytrain-tick-${local.install_id}"
  description      = "Starts the ComplyTrain connector's worker job to ask ComplyTrain for work."
  schedule         = local.webhook ? "*/15 * * * *" : "* * * * *"
  time_zone        = "Etc/UTC"
  attempt_deadline = "30s"

  # A tick that could not start the job is followed by the next one.
  retry_config {
    retry_count = 0
  }

  http_target {
    http_method = "POST"
    uri         = "https://run.googleapis.com/v2/${local.worker_job}:run"
    headers     = { "Content-Type" = "application/json" }
    body        = base64encode(jsonencode({ overrides = { containerOverrides = [{ args = ["worker", "tick"] }] } }))

    oauth_token {
      service_account_email = google_service_account.worker.email
      scope                 = "https://www.googleapis.com/auth/cloud-platform"
    }
  }

  # Ticks start only once the install step has enrolled the connector.
  depends_on = [google_cloud_run_v2_job_iam_member.worker_run, data.http.install_record]
}
