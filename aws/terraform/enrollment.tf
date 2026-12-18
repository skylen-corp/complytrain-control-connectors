# ---------------------------------------------------------------- enrollment

# Enrolls at install, so a refused token, an unreachable ComplyTrain or a Security Hub that cannot be
# read fails `terraform apply` with the reason. Terraform has no custom resources: the worker is
# invoked once with {"action":"enroll"}, and a failure is the invocation's error.
#
# What re-runs the enrollment when it changes, as the stack's Enrollment properties do. A new token
# enrolls again; a new trigger_mode without one is refused with the explanation.
resource "terraform_data" "enrollment" {
  input = {
    api_url          = var.api_url
    producer_code    = var.producer_code
    trigger_mode     = var.trigger_mode
    enrollment_token = local.token_version
  }
}

resource "aws_lambda_invocation" "enrollment" {
  function_name = aws_lambda_function.worker.function_name
  input         = jsonencode({ action = "enroll" })

  lifecycle {
    # Replaced rather than updated, so an enrollment that failed is not recorded as done: the next
    # apply invokes it again and fails again until the cause is fixed.
    replace_triggered_by = [terraform_data.enrollment]
  }

  depends_on = [aws_secretsmanager_secret_version.enrollment_token]
}
