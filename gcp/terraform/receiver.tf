# ---------------------------------------------------------------- webhook receiver (webhook mode only)

resource "google_secret_manager_secret_iam_member" "receiver_access" {
  count = local.webhook ? 1 : 0

  project   = var.project_id
  secret_id = google_secret_manager_secret.connector.secret_id
  role      = "roles/secretmanager.secretAccessor"
  member    = google_service_account.receiver[0].member
}

resource "google_project_iam_member" "receiver_state" {
  count = local.webhook ? 1 : 0

  project = var.project_id
  role    = "roles/datastore.user"
  member  = google_service_account.receiver[0].member

  condition {
    title       = "complytrain-${local.install_id}-receiver-state"
    description = "Only the ComplyTrain connector's own Firestore database."
    expression  = "resource.name == \"${local.database}\""
  }
}

# Public, because ComplyTrain calls it from outside Google Cloud without Google credentials. Every
# request must carry ComplyTrain's signature (HMAC-SHA-384, or another version it accepts, over
# method, path, timestamp, nonce and body), a timestamp within five minutes and an unused nonce;
# anything else is refused before the worker is started. The receiver reads no findings and holds only the right to start the worker.
resource "google_cloud_run_v2_service" "receiver" {
  count = local.webhook ? 1 : 0

  project              = var.project_id
  name                 = "complytrain-receiver-${local.install_id}"
  location             = var.region
  description          = "Receives ComplyTrain's signed triggers and starts the connector's worker job."
  deletion_protection  = false
  ingress              = "INGRESS_TRAFFIC_ALL"
  invoker_iam_disabled = true

  template {
    service_account = google_service_account.receiver[0].email
    timeout         = "30s"

    scaling {
      min_instance_count = 0
      max_instance_count = 2
    }

    containers {
      image = var.image
      args  = ["receiver"]

      resources {
        limits = {
          cpu    = "1"
          memory = "256Mi"
        }
        cpu_idle = true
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
    }
  }

  depends_on = [time_sleep.grants]
}

resource "google_cloud_run_v2_job_iam_member" "receiver_run" {
  count = local.webhook ? 1 : 0

  project  = var.project_id
  location = var.region
  name     = google_cloud_run_v2_job.worker.name
  role     = "roles/run.jobsExecutorWithOverrides"
  member   = google_service_account.receiver[0].member
}
