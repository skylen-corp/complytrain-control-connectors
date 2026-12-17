# ---------------------------------------------------------------- webhook receiver (webhook mode only)

resource "aws_iam_role" "receiver" {
  count = local.webhook ? 1 : 0

  name        = "complytrain-receiver-${local.install_id}"
  description = "ComplyTrain connector trigger receiver. Reads the signing secret, records nonces, starts the worker."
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

resource "aws_iam_role_policy" "receiver_receive_triggers" {
  count = local.webhook ? 1 : 0

  name = "receive-triggers"
  role = aws_iam_role.receiver[0].id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "Credentials"
        Effect   = "Allow"
        Action   = "secretsmanager:GetSecretValue"
        Resource = aws_secretsmanager_secret.connector.arn
      },
      {
        Sid      = "Nonces"
        Effect   = "Allow"
        Action   = "dynamodb:PutItem"
        Resource = aws_dynamodb_table.state.arn
      },
      {
        Sid      = "StartWorker"
        Effect   = "Allow"
        Action   = "lambda:InvokeFunction"
        Resource = local.worker_function_arn
      },
      {
        Sid    = "Logs"
        Effect = "Allow"
        Action = ["logs:CreateLogStream", "logs:PutLogEvents"]
        # The log group's streams. CloudFormation's log group ARN ends in ":*"; Terraform's does not.
        Resource = "${aws_cloudwatch_log_group.receiver[0].arn}:*"
      }
    ]
  })
}

resource "aws_lambda_function" "receiver" {
  #checkov:skip=CKV_AWS_50:No X-Ray tracing, as in the CloudFormation template: the receiver only verifies a signature and starts the worker.
  #checkov:skip=CKV_AWS_115:No reserved concurrency, as in the CloudFormation template: an unsigned request is refused within milliseconds, and limiting concurrency would let anyone crowd out ComplyTrain's signed triggers.
  #checkov:skip=CKV_AWS_116:No dead-letter queue: the receiver is invoked synchronously through its Function URL, and ComplyTrain sees the answer.
  #checkov:skip=CKV_AWS_117:Not in a VPC, as in the CloudFormation template: the receiver calls only AWS APIs and needs no access to the customer's networks.
  #checkov:skip=CKV_AWS_173:The environment holds only resource names and ARNs, no secrets; Lambda encrypts it with its own key.
  #checkov:skip=CKV_AWS_272:The bundle is ComplyTrain's published release artefact, the same one the CloudFormation template runs; Lambda code signing would need a signing profile in the customer's account.
  count = local.webhook ? 1 : 0

  function_name = "complytrain-receiver-${local.install_id}"
  description   = "ComplyTrain control connector - verifies ComplyTrain's signed triggers"
  runtime       = "nodejs24.x"
  architectures = ["arm64"]
  handler       = "index.receiver"
  memory_size   = 256
  timeout       = 10
  role          = aws_iam_role.receiver[0].arn
  s3_bucket     = local.code_bucket
  s3_key        = local.code_key

  logging_config {
    log_group  = aws_cloudwatch_log_group.receiver[0].name
    log_format = "Text"
  }

  environment {
    variables = {
      SECRET_ARN          = aws_secretsmanager_secret.connector.arn
      STATE_TABLE         = aws_dynamodb_table.state.name
      WORKER_FUNCTION_ARN = local.worker_function_arn
    }
  }

  depends_on = [aws_iam_role_policy.receiver_receive_triggers]
}

resource "aws_lambda_function_url" "receiver" {
  #checkov:skip=CKV_AWS_258:Public by design: ComplyTrain calls it from outside the account. Only a request signed with the connector's secret, at most five minutes old, with an unseen nonce, is acted on.
  count = local.webhook ? 1 : 0

  # Anyone may call it; only a request signed with the connector's secret is acted on.
  authorization_type = "NONE"
  function_name      = aws_lambda_function.receiver[0].arn
}

resource "aws_lambda_permission" "receiver_url" {
  #checkov:skip=CKV_AWS_301:The Function URL is public by design (see aws_lambda_function_url.receiver); the receiver verifies every request's signature.
  count = local.webhook ? 1 : 0

  action                 = "lambda:InvokeFunctionUrl"
  function_name          = aws_lambda_function.receiver[0].function_name
  function_url_auth_type = "NONE"
  principal              = "*"
}

resource "aws_lambda_permission" "receiver_url_invoke" {
  #checkov:skip=CKV_AWS_301:Only through the Function URL (invoked_via_function_url), which is public by design; the receiver verifies every request's signature.
  count = local.webhook ? 1 : 0

  action                   = "lambda:InvokeFunction"
  function_name            = aws_lambda_function.receiver[0].function_name
  invoked_via_function_url = true
  principal                = "*"
}
