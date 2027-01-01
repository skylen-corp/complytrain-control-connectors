# ---------------------------------------------------------------- worker

resource "aws_iam_role" "worker" {
  name        = "complytrain-worker-${local.install_id}"
  description = "ComplyTrain connector worker. Reads Security Hub and AWS Assurance; writes only its own secret, table and schedules."
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect    = "Allow"
        Principal = { Service = "lambda.amazonaws.com" }
        Action    = "sts:AssumeRole"
      }
    ]
  })
}

resource "aws_iam_role_policy" "worker_read_security_hub" {
  #checkov:skip=CKV_AWS_355:Organizations offers no resource narrower than "*" for listing a parent's accounts and organisational units; the statement allows only those two reads.
  name = "read-security-hub"
  role = aws_iam_role.worker.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "ReadControlFindings"
        Effect   = "Allow"
        Action   = "securityhub:GetFindings"
        Resource = "arn:${local.partition}:securityhub:${local.region}:${local.account_id}:hub/default"
      },
      {
        # BatchGetSecurityControls has no resource type: IAM only grants it on "*".
        Sid      = "ReadControlDefinitions"
        Effect   = "Allow"
        Action   = "securityhub:BatchGetSecurityControls"
        Resource = "*"
      },
      {
        # Security Hub also authorises BatchGetSecurityControls as DescribeStandardsControls on the
        # hub: without it every call is refused ("not authorized to perform:
        # securityhub:DescribeStandardsControls on resource: ...:hub/default").
        Sid      = "DescribeControlStatus"
        Effect   = "Allow"
        Action   = "securityhub:DescribeStandardsControls"
        Resource = "arn:${local.partition}:securityhub:${local.region}:${local.account_id}:hub/default"
      },
      {
        Sid      = "ReEvaluateOwnConfigRules"
        Effect   = "Allow"
        Action   = "config:StartConfigRulesEvaluation"
        Resource = "arn:${local.partition}:config:*:${local.account_id}:config-rule/*"
      },
      {
        Sid      = "ResolveOrganizationalUnits"
        Effect   = "Allow"
        Action   = ["organizations:ListAccountsForParent", "organizations:ListOrganizationalUnitsForParent"]
        Resource = "*"
      }
    ]
  })
}

resource "aws_iam_role_policy" "worker_read_aws_assurance" {
  name = "read-aws-assurance"
  role = aws_iam_role.worker.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        # Used only when assurance_environment_arn names an environment; StartAssessment is
        # "Re-evaluate now", the one action beyond reading. GetEnvironment tells which
        # accounts and Regions the environment's results cover (#15).
        Sid      = "ReadAndReassessControls"
        Effect   = "Allow"
        Action   = ["assurance:GetControlStatus", "assurance:GetEnvironment", "assurance:StartAssessment"]
        Resource = "arn:${local.partition}:assurance:*:${local.account_id}:environment/*"
      }
    ]
  })
}

resource "aws_iam_role_policy" "worker_own_resources" {
  name = "own-resources"
  role = aws_iam_role.worker.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "Credentials"
        Effect   = "Allow"
        Action   = ["secretsmanager:GetSecretValue", "secretsmanager:PutSecretValue"]
        Resource = aws_secretsmanager_secret.connector.arn
      },
      {
        Sid      = "State"
        Effect   = "Allow"
        Action   = ["dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:UpdateItem", "dynamodb:DeleteItem"]
        Resource = aws_dynamodb_table.state.arn
      },
      {
        Sid      = "WakeUps"
        Effect   = "Allow"
        Action   = "scheduler:CreateSchedule"
        Resource = "arn:${local.partition}:scheduler:${local.region}:${local.account_id}:schedule/${aws_scheduler_schedule_group.connector.name}/*"
      },
      {
        Sid      = "PassSchedulerRole"
        Effect   = "Allow"
        Action   = "iam:PassRole"
        Resource = aws_iam_role.scheduler.arn
        Condition = {
          StringEquals = { "iam:PassedToService" = "scheduler.amazonaws.com" }
        }
      },
      {
        Sid    = "Logs"
        Effect = "Allow"
        Action = ["logs:CreateLogStream", "logs:PutLogEvents"]
        # The log group's streams. CloudFormation's log group ARN ends in ":*"; Terraform's does not.
        Resource = "${aws_cloudwatch_log_group.worker.arn}:*"
      }
    ]
  })
}

resource "aws_lambda_function" "worker" {
  #checkov:skip=CKV_AWS_50:No X-Ray tracing, as in the CloudFormation template: the worker's runs are logged, and tracing would need further permissions.
  #checkov:skip=CKV_AWS_115:No reserved concurrency, as in the CloudFormation template: runs never overlap because each holds a lease in the state table.
  #checkov:skip=CKV_AWS_116:No dead-letter queue, as in the CloudFormation template: a failed tick is followed by the next one, and the enrollment invocation is synchronous.
  #checkov:skip=CKV_AWS_117:Not in a VPC, as in the CloudFormation template: the worker calls only AWS APIs and ComplyTrain over the internet, and needs no access to the customer's networks.
  #checkov:skip=CKV_AWS_173:The environment holds only names, addresses and the scope, no secrets; Lambda encrypts it with its own key.
  #checkov:skip=CKV_AWS_272:The bundle is ComplyTrain's published release artefact, the same one the CloudFormation template runs; Lambda code signing would need a signing profile in the customer's account.
  function_name = local.worker_function_name
  description   = "ComplyTrain control connector - reads Security Hub and reports to ComplyTrain"
  runtime       = "nodejs24.x"
  architectures = ["arm64"]
  handler       = "index.worker"
  memory_size   = 512
  timeout       = 300
  role          = aws_iam_role.worker.arn
  s3_bucket     = local.code_bucket
  s3_key        = local.code_key

  logging_config {
    log_group  = aws_cloudwatch_log_group.worker.name
    log_format = "Text"
  }

  environment {
    variables = {
      COMPLYTRAIN_API_URL           = var.api_url
      COMPLYTRAIN_PRODUCER_CODE     = var.producer_code
      TRIGGER_MODE                  = var.trigger_mode
      TRIGGER_URL                   = local.webhook ? aws_lambda_function_url.receiver[0].function_url : ""
      SCOPE_ORGANIZATIONAL_UNIT_IDS = join(",", var.organizational_unit_ids)
      SCOPE_ACCOUNT_IDS             = join(",", var.account_ids)
      SCOPE_REGIONS                 = join(",", var.regions)
      SECRET_ARN                    = aws_secretsmanager_secret.connector.arn
      STATE_TABLE                   = aws_dynamodb_table.state.name
      SCHEDULE_GROUP                = aws_scheduler_schedule_group.connector.name
      SCHEDULER_ROLE_ARN            = aws_iam_role.scheduler.arn
      RECHECK_WAIT_SECONDS          = tostring(var.recheck_wait_seconds)
      SECURITY_HUB                  = var.security_hub
      ASSURANCE_ENVIRONMENT_ARN     = var.assurance_environment_arn
      ASSURANCE_PROJECT             = var.assurance_project
      # Names the module's variables in what the connector tells you to do.
      INSTALLED_WITH = "terraform"
    }
  }

  # The policies are separate resources here (inline in the stack's role): the function, and so its
  # first run, waits for them.
  depends_on = [aws_iam_role_policy.worker_read_security_hub, aws_iam_role_policy.worker_read_aws_assurance, aws_iam_role_policy.worker_own_resources]
}

resource "aws_iam_role" "scheduler" {
  name        = "complytrain-scheduler-${local.install_id}"
  description = "Lets EventBridge Scheduler invoke the ComplyTrain connector worker, and nothing else."
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect    = "Allow"
        Principal = { Service = "scheduler.amazonaws.com" }
        Action    = "sts:AssumeRole"
        Condition = {
          StringEquals = { "aws:SourceAccount" = local.account_id }
        }
      }
    ]
  })
}

resource "aws_iam_role_policy" "scheduler_invoke_worker" {
  name = "invoke-worker"
  role = aws_iam_role.scheduler.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = "lambda:InvokeFunction"
        Resource = local.worker_function_arn
      }
    ]
  })
}

resource "aws_scheduler_schedule" "tick" {
  #checkov:skip=CKV_AWS_297:Encrypted with EventBridge Scheduler's AWS owned key, as in the CloudFormation template; the schedule holds nothing but the input {"action":"tick"}.
  name        = "complytrain-tick"
  group_name  = aws_scheduler_schedule_group.connector.name
  description = local.poll ? "ComplyTrain connector - poll for work every minute" : "ComplyTrain connector - sweep for scheduled work and missed triggers every 15 minutes"

  schedule_expression = local.poll ? "rate(1 minute)" : "rate(15 minutes)"
  state               = "ENABLED"

  flexible_time_window {
    mode = "OFF"
  }

  target {
    arn      = aws_lambda_function.worker.arn
    role_arn = aws_iam_role.scheduler.arn
    input    = jsonencode({ action = "tick" })

    # A missed tick is not retried: the next one comes soon.
    retry_policy {
      maximum_retry_attempts       = 0
      maximum_event_age_in_seconds = 60
    }
  }

  # No tick before the connector is enrolled, and none after a refused enrollment.
  depends_on = [aws_lambda_invocation.enrollment, aws_iam_role_policy.scheduler_invoke_worker]
}
