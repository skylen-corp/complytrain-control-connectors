output "secret_fingerprint" {
  description = "SHA-256 of the signing secret. ComplyTrain shows the same fingerprint for the producer."
  value       = jsondecode(aws_lambda_invocation.enrollment.result).secretFingerprint
}

output "worker_log_group" {
  description = "Where the connector logs each run."
  value       = aws_cloudwatch_log_group.worker.name
}
