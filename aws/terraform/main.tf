# The ComplyTrain control connector for AWS, installed with Terraform. It creates the same resources,
# with the same permissions, as the CloudFormation template (template/connector.yaml); the test
# test/terraform-drift.test.ts fails when the two drift apart.

data "aws_partition" "current" {}

data "aws_region" "current" {}

data "aws_caller_identity" "current" {}

# Unique to this install, as the stack's id is to a stack. It names the resources, and the worker
# function's name is known before the function exists, so the roles that may invoke it can name it.
resource "random_uuid" "install" {}

locals {
  partition  = data.aws_partition.current.partition
  region     = data.aws_region.current.region
  account_id = data.aws_caller_identity.current.account_id

  install_id = random_uuid.install.result
  webhook    = var.trigger_mode == "webhook"
  poll       = var.trigger_mode == "poll"

  worker_function_name = "complytrain-worker-${local.install_id}"
  worker_function_arn  = "arn:${local.partition}:lambda:${local.region}:${local.account_id}:function:${local.worker_function_name}"

  # The Lambda bundle of this release, in the region's public release bucket. The release of the
  # module and of the template are the same tag, so both run the same bundle.
  release_version = "0.10.0"
  code_bucket     = "complytrain-connectors-${local.region}"
  code_key        = "aws/${local.release_version}/connector-lambda.zip"

  # Changes with every new token, so applying one writes it into the secret and enrolls again. A
  # 48-bit prefix of the token's hash identifies the token without revealing it.
  token_version = parseint(substr(sha256(var.enrollment_token), 0, 12), 16)
}

# ---------------------------------------------------------------- state

resource "aws_secretsmanager_secret" "connector" {
  #checkov:skip=CKV_AWS_149:Encrypted with the account's default Secrets Manager key, as the CloudFormation template does; a customer managed key would add a key policy to maintain and nothing the connector's roles do not already restrict.
  #checkov:skip=CKV2_AWS_57:Not rotated by Secrets Manager: the signing secret is issued by ComplyTrain, and is replaced by enrolling again with a new token.
  name        = "complytrain-connector-${local.install_id}"
  description = "ComplyTrain connector credentials. Holds the enrollment token until the first run exchanges it for the signing secret."
}

# Holds only the token until the first run replaces it with the credentials. The token is write-only:
# Terraform sends it to Secrets Manager and keeps nothing of it but local.token_version.
resource "aws_secretsmanager_secret_version" "enrollment_token" {
  secret_id                = aws_secretsmanager_secret.connector.id
  secret_string_wo         = jsonencode({ enrollmentToken = var.enrollment_token })
  secret_string_wo_version = local.token_version
}

resource "aws_dynamodb_table" "state" {
  #checkov:skip=CKV_AWS_28:The table holds only nonces, the run lease and waiting re-checks, all expiring within hours; there is nothing a point-in-time restore would recover.
  #checkov:skip=CKV_AWS_119:Encrypted at rest with the AWS-managed key aws/dynamodb, as the CloudFormation template does; only the connector's own roles can use the table.
  name         = "complytrain-connector-${local.install_id}"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "pk"

  attribute {
    name = "pk"
    type = "S"
  }

  ttl {
    attribute_name = "expiresAt"
    enabled        = true
  }

  # KMS with no key given: the AWS-managed key aws/dynamodb.
  server_side_encryption {
    enabled = true
  }
}

resource "aws_scheduler_schedule_group" "connector" {
  name = "complytrain-${local.install_id}"
}

resource "aws_cloudwatch_log_group" "worker" {
  #checkov:skip=CKV_AWS_158:Encrypted with CloudWatch Logs' own key, as the CloudFormation template does; the logs hold no credentials.
  #checkov:skip=CKV_AWS_338:The retention is the customer's choice (log_retention_in_days, default 90 days, as in the CloudFormation template).
  name              = "/aws/lambda/${local.worker_function_name}"
  retention_in_days = var.log_retention_in_days
}

resource "aws_cloudwatch_log_group" "receiver" {
  #checkov:skip=CKV_AWS_158:Encrypted with CloudWatch Logs' own key, as the CloudFormation template does; the logs hold no credentials.
  #checkov:skip=CKV_AWS_338:The retention is the customer's choice (log_retention_in_days, default 90 days, as in the CloudFormation template).
  count = local.webhook ? 1 : 0

  name              = "/aws/lambda/complytrain-receiver-${local.install_id}"
  retention_in_days = var.log_retention_in_days
}
