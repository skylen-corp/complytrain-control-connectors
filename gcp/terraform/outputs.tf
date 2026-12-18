output "secret_fingerprint" {
  description = "SHA-256 of the signing secret. ComplyTrain shows the same fingerprint for the producer."
  value       = local.install_record.secretFingerprint.stringValue
}

output "job_name" {
  description = "The worker Cloud Run job, in the host project and region. Its executions are the connector's runs, and their logs show what each run reported."
  value       = google_cloud_run_v2_job.worker.name
}
