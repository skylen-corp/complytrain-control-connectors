# ComplyTrain control connector for AWS

The connector reads your **AWS Security Hub CSPM** control findings, and, if you name an AWS Assurance environment, your **AWS Assurance** control results, and reports them, signed, to your ComplyTrain organisation as evidence for your controls. It runs in your AWS account as two small Lambda functions, installed with one CloudFormation stack or, if you manage your AWS accounts with Terraform, with the Terraform module in [`terraform/`](terraform/). ComplyTrain never receives AWS credentials and never calls AWS.

- [Before you install](#before-you-install)
- [Install](#install)
- [Parameters](#parameters)
- [Install with Terraform](#install-with-terraform)
- [How "Re-evaluate now" reaches the connector](#how-re-evaluate-now-reaches-the-connector)
- [What the connector reads, and how it counts](#what-the-connector-reads-and-how-it-counts)
- [Why a result can lag the Security Hub console](#why-a-result-can-lag-the-security-hub-console)
- [AWS Assurance (optional)](#aws-assurance-optional)
- [Permissions, and why each is needed](#permissions-and-why-each-is-needed)
- [What the stack creates](#what-the-stack-creates)
- [Operating the connector](#operating-the-connector)
- [Development](#development)

## Before you install

- **Install once, in the right place.** Security Hub aggregates findings from every account and region of an AWS Organization into its **delegated administrator account**, in the **aggregation region**. Install the connector there, and one stack covers the whole organisation. Installed anywhere else it sees only that account and region.
- **The aggregation region must be a release region.** A Lambda function loads its code from a bucket in its own region, and the connector is published in **eu-north-1, eu-west-1 and eu-central-1**. If your aggregation region is another one, ask ComplyTrain support to add it.
- **Security Hub CSPM must be enabled** there, with cross-region aggregation configured if you use more than one region. The stack checks this when it is created and fails with the reason if it cannot read Security Hub. A connector that reads only AWS Assurance (`SecurityHub` set to `off`, see [AWS Assurance](#aws-assurance-optional)) needs neither, and skips the check.
- **Consolidated control findings** are recommended (Security Hub's default for new accounts). With them off, each enabled standard has its own finding per resource; the connector still counts each resource once.
- **AWS Config** must record the resources Security Hub's controls check, as Security Hub itself requires.

## Install

1. In ComplyTrain, open **Reporting systems**, choose **Connect a cloud**, then AWS. ComplyTrain creates the producer and gives you an install link holding your API address, the producer code and a **single-use enrollment token**. The link never holds the signing secret.
2. Open the link while signed in to the delegated administrator account, in the aggregation region. CloudFormation opens its quick-create page for the stack `ComplyTrainControlConnector` with the parameters filled in.
3. Optionally narrow what the connector reads (organisational units, accounts, regions), choose the trigger mode, acknowledge that the stack creates IAM roles, and create the stack.

While the stack is created, the connector **enrolls**: it presents the token to ComplyTrain once, receives its signing secret and stores it in the stack's own Secrets Manager secret. The token is then spent. If ComplyTrain refuses the token (used, expired or revoked), cannot be reached, or Security Hub cannot be read, the stack fails and rolls back, and the CloudFormation events show why.

The stack's outputs show the **secret's fingerprint** (SHA-256). ComplyTrain shows the same fingerprint for the producer, so you can check that the connector holds the secret ComplyTrain issued.

The enrollment token lives 15 minutes unless your organisation set a longer lifetime in ComplyTrain. If it expires before the stack is created, issue a new one in ComplyTrain.

## Parameters

| Parameter | Meaning |
|---|---|
| `ApiUrl` | Your organisation's ComplyTrain API origin, e.g. `https://acme.api.complytrain.net`. Filled in by the link. |
| `ProducerCode` | The producer ComplyTrain created for this connector. Filled in by the link. |
| `EnrollmentToken` | The single-use token. Hidden (`NoEcho`); kept only until enrollment replaces it with the credentials. |
| `TriggerMode` | `poll` (default) or `webhook`; see below. |
| `OrganizationalUnitIds` | `ou-…` or `r-…` ids. Only accounts under them are read. Empty: the whole organisation. |
| `AccountIds` | 12-digit account ids. Only these are read (within the organisational units, if both are given). Empty: every account in scope. |
| `Regions` | Only findings from these regions are read. Empty: every aggregated region. |
| `SecurityHub` | `read` (default): read Security Hub CSPM control findings. `off`: read only AWS Assurance, which then must be named below; Security Hub need not be enabled. |
| `AssuranceEnvironmentArn` | Optional. The AWS Assurance environment, in this account, whose control results answer ComplyTrain's framework controls; see [AWS Assurance](#aws-assurance-optional). Empty (default): the connector does not read Assurance. |
| `AssuranceProject` | The project in that environment whose results are read. Set together with `AssuranceEnvironmentArn`, or leave both empty. |
| `RecheckWaitSeconds` | After asking AWS Config to evaluate a control again, or AWS Assurance to assess one again, how long to wait before reading and reporting (60–3600, default 600). |
| `LogRetentionInDays` | How long the functions' logs are kept (default 90). |

These parameters are the boundary of what the connector reads. A ComplyTrain control bound to a target outside them is reported as **not assessed**, never read.

Scoping by organisational unit needs this account to be able to list AWS Organizations accounts (`organizations:ListAccountsForParent`, `ListOrganizationalUnitsForParent`). Only the Organizations management account, or an account it delegated Organizations administration to (for example with an Organizations resource-based delegation policy), may do that; the Security Hub delegated administrator is not one by default. Without it, scope by `AccountIds` instead.

## Install with Terraform

The module in [`terraform/`](terraform/) installs the same resources, with the same permissions, as the CloudFormation stack; a test (`test/terraform-drift.test.ts`) fails whenever the two differ. Install one or the other in an account, not both. Everything else in this README applies to both: read *parameter* as *variable* (`ApiUrl` is `api_url`, and so on).

It needs Terraform 1.11 or later (the enrollment token is a write-only argument, so it is never stored in the Terraform state), the `hashicorp/aws` provider 6.75 or later within 6.x, and `hashicorp/random` 3.9.1 or later within 3.x. Configure the AWS provider for the Security Hub delegated administrator account and the region that aggregates findings, as for the stack ([Before you install](#before-you-install)). The identity that runs Terraform needs the same permissions as one that creates the stack: to create the IAM roles, functions, secret, table, schedules and log groups below, and to read the release bundle from `complytrain-connectors-<region>`.

### Example

In ComplyTrain, open **Reporting systems**, choose **Connect a cloud**, AWS and the Terraform option. ComplyTrain shows the values to fill in, with a fresh single-use enrollment token.

```hcl
provider "aws" {
  region = "eu-central-1" # the region that aggregates Security Hub findings
}

variable "enrollment_token" {
  type      = string
  sensitive = true
}

module "complytrain_connector" {
  source = "git::https://github.com/skylen-corp/complytrain-control-connectors.git//aws/terraform?ref=aws-v0.10.0"

  api_url          = "https://acme.api.complytrain.net"
  producer_code    = "aws-prod"
  enrollment_token = var.enrollment_token
  trigger_mode     = "poll"

  # Optional: narrow what the connector reads.
  # account_ids = ["111122223333"]
  # regions     = ["eu-central-1", "eu-west-1"]
}

output "complytrain_secret_fingerprint" {
  value = module.complytrain_connector.secret_fingerprint
}
```

Pass the token from the environment rather than writing it into a file: `TF_VAR_enrollment_token='ctet_…' terraform apply`. Each release of the module is the git tag `aws-v<version>`; the module runs that release's Lambda bundle, the same one the stack of that release runs.

### Inputs

| Variable | Type | Default | Meaning |
|---|---|---|---|
| `api_url` | string | required | Your organisation's ComplyTrain API origin, e.g. `https://acme.api.complytrain.net`. |
| `producer_code` | string | required | The producer ComplyTrain created for this connector. |
| `enrollment_token` | string, sensitive | required | The single-use token. Write-only: Terraform writes it into the module's secret and keeps only a 48-bit prefix of its SHA-256 hash, to notice a new token. |
| `trigger_mode` | string | `poll` | `poll` or `webhook`; see [How "Re-evaluate now" reaches the connector](#how-re-evaluate-now-reaches-the-connector). |
| `organizational_unit_ids` | list(string) | `[]` | `ou-…` or `r-…` ids. Only accounts under them are read. Empty: the whole organisation. |
| `account_ids` | list(string) | `[]` | 12-digit account ids. Only these are read. Empty: every account in scope. |
| `regions` | list(string) | `[]` | Only findings from these regions are read. Empty: every aggregated region. |
| `security_hub` | string | `read` | `read` or `off`, as the stack's `SecurityHub`. With `off`, `assurance_environment_arn` and `assurance_project` must be set. |
| `assurance_environment_arn` | string | `""` | Optional. The AWS Assurance environment whose control results are read; see [AWS Assurance](#aws-assurance-optional). Empty: the connector does not read Assurance. |
| `assurance_project` | string | `""` | The project in that environment. Set together with `assurance_environment_arn`, or leave both empty. |
| `recheck_wait_seconds` | number | `600` | After asking AWS Config to evaluate a control again, or AWS Assurance to assess one again, how long to wait before reading and reporting (60–3600). |
| `log_retention_in_days` | number | `90` | How long the functions' logs are kept; one of CloudWatch Logs' retention periods. |

The variables validate their values as the stack's parameters do, so a malformed value fails at `terraform plan`.

### Outputs

| Output | Meaning |
|---|---|
| `secret_fingerprint` | SHA-256 of the signing secret. ComplyTrain shows the same fingerprint for the producer. |
| `worker_log_group` | The worker's log group, where the connector logs each run. |

### Enrollment

Terraform has no custom resources, so the module enrolls by invoking the worker function once (`aws_lambda_invocation`) after creating it. If ComplyTrain refuses the token, cannot be reached, or Security Hub cannot be read, `terraform apply` fails with the reason in the error. Unlike a stack, Terraform rolls nothing back: the resources created so far stay, and the schedule is not created until the connector is enrolled. Fix the cause (for a refused or expired token, issue a new one in ComplyTrain and set `enrollment_token` to it) and run `terraform apply` again; the enrollment runs again until it succeeds.

**Re-enroll** (a revoked secret, a changed trigger mode): issue a new token in ComplyTrain, set `enrollment_token` to it (and `trigger_mode` to the new mode, if it changes) and apply. The new token replaces the credentials. Changing `trigger_mode` without a new token fails at the enrollment with that explanation. Because Terraform does not roll back, the functions are then already configured for the new mode while ComplyTrain keeps the mode it enrolled; the connector keeps asking for work on its old schedule and logs the mismatch on every run. Set `trigger_mode` back, or apply it together with a new token.

### Uninstall

Run `terraform destroy` (or remove the module and apply). It removes everything the module created. Secrets Manager keeps the deleted secret recoverable for its default 30-day recovery window, then deletes it. Then remove or disable the producer in ComplyTrain, after which ComplyTrain refuses the connector's secret.

### What the module creates

The resources of [What the stack creates](#what-the-stack-creates), named `complytrain-…-<install id>` (a random id kept in the Terraform state, as a stack has its own id), with one difference: instead of the `Enrollment` custom resource, an `aws_lambda_invocation` of the worker enrolls, and a `terraform_data` resource holds the inputs whose change enrolls again (`api_url`, `producer_code`, `trigger_mode`, `enrollment_token`).

## How "Re-evaluate now" reaches the connector

When someone presses **Re-evaluate now** in ComplyTrain, the request has to reach the connector. Choose how with `TriggerMode`:

| | `poll` (default) | `webhook` |
|---|---|---|
| How | The connector asks ComplyTrain for work every minute. | ComplyTrain calls the connector's Lambda Function URL at once. The connector also asks for work every 15 minutes, for scheduled checks and for any call that did not arrive. |
| Inbound endpoint | None. | A public Function URL. It acts only on a request signed with the connector's secret, at most five minutes old, whose single-use nonce it has not seen; anything else is refused with HTTP 401. Even an accepted call only makes the connector fetch its work list from ComplyTrain; its content is never acted on. |
| Delay | Up to a minute. | Seconds. |

ComplyTrain records the trigger mode at enrollment. To change it, issue a new enrollment token in ComplyTrain and update the stack with the new token and the new mode together; an update that changes only the mode fails with that explanation.

## What the connector reads, and how it counts

Each AWS implementation of a ComplyTrain control is one Security Hub control: the implementation `AWS-S3.1` is Security Hub's `S3.1`. What an implementation reads depends on the target it is bound to in ComplyTrain, always within the stack's scope:

| The target names | The connector reads |
|---|---|
| nothing (the organisation) | every account and region in the stack's scope |
| `aws_ou` | the accounts under that organisational unit, nested units included (needs AWS Organizations access, see [Parameters](#parameters)) |
| `aws_account` | that account only: another account's failures are never reported against it |
| `region` as well | only that region |

For a control due in ComplyTrain, the connector reads that control's **active** findings in that scope and reports:

- **examined**: the resources Security Hub reached a verdict on;
- **passed**: those whose finding is `PASSED`;
- for each failure, the resource (its ARN; an account-level resource is named with its region, because regional controls such as EC2.7 evaluate the account once per region), the control and Security Hub's reason;
- **when Security Hub evaluated** what is reported: the oldest evaluation among the counted findings, so the report never looks fresher than its stalest part.

The rules:

| Security Hub says | The connector reports |
|---|---|
| `PASSED` | Passed. |
| `FAILED` | Failed, with the resource and reason. |
| `FAILED`, workflow status `SUPPRESSED` | Still failed, noting that the finding is suppressed. Suppressing a finding does not make the resource compliant; record a tolerated failure as an exception in ComplyTrain, where it is evidence. |
| `NOT_AVAILABLE` or `WARNING` | Not counted: Security Hub could not decide. |
| Archived finding | Not counted: the resource is gone or the control disabled. |
| **No finding at all** | **Not assessed, never passed.** The report says why: the control is disabled, Security Hub does not know it, or nothing it checks exists in scope. |

A resource with one finding per standard (consolidated control findings off) counts once, at its latest evaluation. Findings without a `SecurityControlId` (from before Security Hub introduced it) are not read.

## Why a result can lag the Security Hub console

The connector reports what Security Hub holds when it reads, and says when Security Hub evaluated it. A result can differ from what you see after fixing something because:

- **Security Hub evaluates on its own schedule.** Change-triggered controls are re-evaluated within minutes of AWS Config recording the change; periodic controls run every 12 or 24 hours. Until then, Security Hub (and so ComplyTrain) still shows the old result. ComplyTrain shows "AWS last evaluated at …" so a stale failure is not mistaken for a fix that did not work.
- **Re-evaluate now can only ask, and only in this account.** For a re-check, the connector asks AWS Config to evaluate the Config rules behind the control again (`StartConfigRulesEvaluation`), waits `RecheckWaitSeconds`, and then reports whatever Security Hub has. AWS Config evaluates the last *recorded* configuration, and the rules of member accounts belong to those accounts, so for them the connector reports Security Hub's latest result without a new evaluation. If AWS refuses the request, the re-check is answered at once with the current result, and the connector's log says why.
- **Aggregation takes time.** Findings from member accounts and other regions reach the aggregation region within minutes, not instantly.
- **Suppressed findings count as failed** in ComplyTrain, while the console's control status leaves them out.
- **Scheduled checks** in ComplyTrain run when their occurrence is due, not whenever Security Hub changes.

## AWS Assurance (optional)

AWS Assurance assesses an AWS environment against a compliance framework's own controls (NIST SP 800-53 Rev. 5, for example) and says, requirement by requirement, whether each is met. When you name an Assurance environment and project, the connector also answers ComplyTrain's framework controls from Assurance, next to Security Hub. ComplyTrain still holds no AWS credentials: the connector reads Assurance in your account, as it reads Security Hub.

**Security Hub, Assurance or both.** With `SecurityHub` left at `read` and an Assurance environment named, the connector reads both, each for the ComplyTrain controls routed to it. With `SecurityHub` set to `off` it reads only Assurance: Security Hub need not be enabled, the install does not check it, and a ComplyTrain control routed to Security Hub is reported as not assessed, saying the connector is installed not to read it. The install cannot check the Assurance environment without starting a billed assessment, so a wrong ARN or project shows on the first report instead: the read fails, the occurrence stays open and the worker's log says why.

**Set it up.** In AWS Assurance, create an environment covering the accounts and regions to assess, create a project in it and enable the framework (NIST SP 800-53 Rev. 5 is the one ComplyTrain routes today). Then update the stack with `AssuranceEnvironmentArn` and `AssuranceProject`, or set the module's `assurance_environment_arn` and `assurance_project` and run `terraform apply`. The connector reads Assurance in the region of the environment's ARN. **AWS bills Assurance** for each control it assesses and for the evidence it stores; see AWS's pricing page before enabling a framework.

**Which ComplyTrain controls it answers.** This release ships a second routing catalogue, for the ComplyTrain NIST SP 800-53 Rev. 5 pack (`catalogue/aws-assurance-nist-sp-800-53-r5.json`). An implementation `AWS-ASSURANCE-NIST-SP-800-53-R5-<control>` reads the Assurance controls that ComplyTrain's control is mapped to, and only those Assurance assesses from AWS configuration (`automated-scan` or `hybrid`); controls Assurance assesses only from documents you upload are not read. A ComplyTrain control with several mapped Assurance controls combines them.

**Which systems it answers for.** Assurance's result is for its whole environment and project; it cannot be narrowed to one account or region. So the account, organizational unit and region set on a ComplyTrain system do not narrow what is read. They decide whether Assurance's result is that system's result at all:

| The system in ComplyTrain | A single-account environment | An organization environment |
|---|---|---|
| No account, unit or region (stands for everything the connection can see) | Answered | Answered |
| The environment's own account (this account) | Answered | Not assessed |
| Another account, or an organizational unit | Not assessed | Not assessed |
| A region | Answered only if the environment evaluates exactly that region | Not assessed |

A system that is not answered gets "not assessed" with the reason, never another scope's result. The connector reads the environment's scope with `assurance:GetEnvironment`. A stack installed before release 0.10.0 lacks that permission: until it is updated, only systems without an account, unit or region are answered.

**How it counts.** Each requirement Assurance lists for a control is one item examined, named `<framework> <version> <requirement>`:

| Assurance says for a requirement | The connector reports |
|---|---|
| `met` | Passed. |
| `partial`, `not_met` | Failed, with Assurance's rationale. |
| `unable_to_assess` | Failed, with Assurance's rationale: Assurance could not show the requirement is met. |
| `not_applicable`, or overridden as not applicable | Not counted. |
| The control is `NOT_ASSESSED` | **Not assessed, never passed**, with the status of Assurance's last assessment. |
| Every requirement not applicable | Not assessed, in Assurance's words. |

This is stricter than Assurance's own control status, which can call a control compliant while a requirement is partial; the report says so. **Re-evaluate now** starts an Assurance assessment of each control (`StartAssessment`, which AWS bills), waits `RecheckWaitSeconds` and reports what Assurance holds then. If no assessment could be started, the re-check is answered at once with the latest result, and the log says why.

## Permissions, and why each is needed

The worker function's role:

| Permission | Resource | Why |
|---|---|---|
| `securityhub:GetFindings` | this account's hub | Read control findings. |
| `securityhub:BatchGetSecurityControls` | `*` (the action has no finer resource) | Say *why* a control has no findings (disabled or unknown). |
| `securityhub:DescribeStandardsControls` | this account's hub | Security Hub checks this permission as well when the connector asks why a control has no findings; without it that question is refused and the report gives only the general reason. Read only. |
| `config:StartConfigRulesEvaluation` | Config rules of this account, any region | Ask for a fresh evaluation on "Re-evaluate now". The only action that does more than read; it changes no resource. |
| `assurance:GetControlStatus`, `assurance:GetEnvironment`, `assurance:StartAssessment` | AWS Assurance environments of this account | Read Assurance control results and which accounts and regions the environment evaluates, and start an assessment on "Re-evaluate now". Used only when `AssuranceEnvironmentArn` names an environment. `StartAssessment` changes no resource; AWS bills the assessment. |
| `organizations:ListAccountsForParent`, `organizations:ListOrganizationalUnitsForParent` | `*` (Organizations has no finer resource for these) | Resolve an organisational unit (the `OrganizationalUnitIds` parameter, or a target's `aws_ou`) to its accounts, nested units included. Read only. Where this account may not read Organizations, AWS refuses it and the connector says so; scope by account instead. |
| `secretsmanager:GetSecretValue`, `secretsmanager:PutSecretValue` | the stack's secret only | Keep the credentials. |
| `dynamodb:GetItem`, `PutItem`, `UpdateItem`, `DeleteItem` | the stack's table only | The run lease and waiting re-checks. |
| `scheduler:CreateSchedule` | the stack's schedule group only | Schedule its own later run after a wait. |
| `iam:PassRole` | the stack's Scheduler role, to `scheduler.amazonaws.com` only | Let those schedules invoke the worker. |
| `logs:CreateLogStream`, `logs:PutLogEvents` | its own log group | Logging. |

The receiver function's role (webhook mode only): read the secret, record nonces in the table (`dynamodb:PutItem`), invoke the worker, write its own logs. The Scheduler role may only invoke the worker.

Nothing in the stack can change any of your other resources.

## What the stack creates

| Resource | Purpose |
|---|---|
| Secrets Manager secret | The enrollment token until the first run, then the signing secret. Encrypted with the account's default Secrets Manager key. |
| DynamoDB table | Trigger nonces, the lease that keeps runs from overlapping, and re-checks waiting for a fresh evaluation. On-demand capacity, so an idle connector costs nothing for it; every item carries a TTL (`expiresAt`) and expires on its own; encrypted at rest with the AWS-managed key. Only the connector's own roles can use it: the worker reads and writes its items, the receiver may only add nonces. |
| Worker Lambda function | Enrollment, reading Security Hub, reporting. Node.js 24, arm64, 512 MB, 5-minute timeout. |
| EventBridge Scheduler schedule and group | The minute's poll (or the 15-minute sweep), and one-time schedules for re-checks, which delete themselves after running. |
| Receiver Lambda function and Function URL | Webhook mode only. |
| IAM roles (worker, receiver, Scheduler) | As above. |
| CloudWatch log groups | The functions' logs, kept `LogRetentionInDays`. |
| `Enrollment` custom resource | Enrolls while the stack is created or updated with a new token. |

Typical cost is a few US dollars a month or less: a short Lambda run every minute (poll) or every 15 minutes (webhook), one secret, and a handful of DynamoDB reads and writes per run (on-demand pricing, no provisioned capacity).

## Operating the connector

- **Logs.** Each run logs one JSON line per event to the worker's log group (stack output `WorkerLogGroup`): reports sent, items not assessed and why, re-checks requested or not possible, refusals.
- **Pause.** Disable the producer in ComplyTrain; the connector's requests are then refused and it reports nothing. Or disable the stack's schedule.
- **Re-enroll** (a revoked secret, a changed trigger mode): issue a new token in ComplyTrain and update the stack's `EnrollmentToken` parameter. The update enrolls again.
- **Uninstall.** Delete the stack; it removes everything it created. Then remove or disable the producer in ComplyTrain.

## Development

```
npm ci
npm run typecheck
npm test
npm run build              # aws/dist/connector-lambda.zip and aws/dist/connector.yaml
npm run lint:template -w @complytrain/control-connector-aws   # needs cfn-lint 1.63.0
```

**Tests.** The connector's real AWS SDK v3 clients are given a request handler that replays AWS's documented example responses (`test/support/replay.ts`, sources in `test/fixtures/SOURCES.md`); the SDK still serialises, signs, parses, retries and paginates. ComplyTrain is played by a local server that checks every signature (`core/test/support/complytrain-stand-in.ts`); the protocol itself is proven against the real application by ComplyTrain's contract test. The documented examples are to be replaced by captures from a sandbox account (skylen-corp/complytrain#5377).

**Static checks.** CI runs `cfn-lint` on the template, and `terraform fmt -check`, `terraform validate`, `tflint` (with the AWS ruleset, `terraform/.tflint.hcl`) and `checkov` on the Terraform module, from pinned container images; none needs AWS credentials. A checkov check the module does not meet is skipped next to the resource, with the reason (`#checkov:skip=…`). To run them locally (Docker), from `aws/terraform`:

```
docker run --rm -v "$PWD":/w -w /w hashicorp/terraform:1.17.3 fmt -check -diff -recursive
docker run --rm -v "$PWD":/w -w /w hashicorp/terraform:1.17.3 init -backend=false -input=false
docker run --rm -v "$PWD":/w -w /w hashicorp/terraform:1.17.3 validate
docker run --rm -v "$PWD":/data -w /data --entrypoint sh ghcr.io/terraform-linters/tflint:v0.66.0 -c 'tflint --init && tflint --format compact'
docker run --rm -v "$PWD":/tf bridgecrew/checkov:3.4.15 -d /tf --framework terraform --compact --quiet
```

**The two installs stay identical.** `test/terraform-drift.test.ts` reads the template and the module as written (no Terraform, no AWS) and fails on any difference in resources, conditions, properties, IAM policy statements, inputs or outputs. A property or argument it does not know how to compare is a difference too, until the test says how the other install matches it. The module's release version (`local.release_version` in `terraform/main.tf`) is compared through the bundle's S3 key with the template's, which `template.test.ts` keeps in step with the package version. Validating the roles' policies with IAM Access Analyzer (`aws accessanalyzer validate-policy`) needs AWS credentials, so it runs in the scheduled live run of #5377, not in CI.

**The routing catalogue** (`catalogue/aws-security-controls.json`) routes one ComplyTrain implementation per Security Hub control: the implementation code is `AWS-` and the Security Hub control id (`AWS-S3.1`), so it cannot collide with another cloud's or a tenant's own codes. A route is narrowed by whichever of `aws_account`, `aws_ou` and `region` the bound target names (the core's `optionalDimensions`). The ids come from AWS's controls reference (https://docs.aws.amazon.com/securityhub/latest/userguide/securityhub-controls-reference.html); the file records the source and the date it was retrieved. Regenerate it with `npm run generate:catalogue -w @complytrain/control-connector-aws` (or `node aws/scripts/generate-catalogue.ts --from <saved page>`). The curated pack version (skylen-corp/complytrain#5379) replaces it, keeping the same implementation codes.

**Release.** The template and the Terraform module name the bundle `s3://complytrain-connectors-<region>/aws/<version>/connector-lambda.zip`; the template itself is served from `aws/latest/connector.yaml` in the same buckets, and the module from the git tag `aws-v<version>`. `template.test.ts` keeps the bundle version and the package version in step. The workflow `release-aws.yml` publishes them when the tag `aws-v<version>` is pushed, into the bucket of every release region (`RELEASE_REGIONS`; the buckets and the publishing role are `distribution/aws/`).
