# Sources of the test fixtures

The AWS connector's tests give the connector's real AWS SDK v3 clients a request handler that replays AWS's own documented example responses (`test/support/replay.ts`). The SDK still serialises, signs, parses, retries and paginates; only the HTTP exchange with AWS is replayed. These fixtures will be replaced by captures from a sandbox account once the scheduled live run of skylen-corp/complytrain#5377 takes them.

## Licences

- **docs.aws.amazon.com.** The AWS Site Terms (https://aws.amazon.com/terms/, "License and Site Access"): documentation is licensed under CC-BY-SA-4.0, and code in it under MIT-0. Every fixture here is a code sample (an example request, response or event), so MIT-0 applies.
- **AWS CLI reference examples (`05-*`).** Published on docs.aws.amazon.com (MIT-0, as above), from `awscli/examples/<service>/<command>.rst` in https://github.com/aws/aws-cli (Apache-2.0).

## Files

Copied verbatim: HTML tags stripped and entities decoded, nothing else changed. Retrieved 2026-12-10 (`01-*`, `05-*`) and 2026-12-11 (the rest).

| File | Source | What it shows |
|---|---|---|
| aws-docs/01-securityhub-control-failed-consolidated-cloudtrail2.json | https://docs.aws.amazon.com/securityhub/latest/userguide/sample-control-findings.html#sample-finding-consolidation | Consolidated FAILED CloudTrail.2 finding, with its AWS Config rule in `ProductFields` |
| aws-docs/01-securityhub-control-passed-consolidated-iam4.json | https://docs.aws.amazon.com/audit-manager/latest/userguide/control-data-sources-ash.html | Consolidated PASSED IAM.4 finding on an `AwsAccount` resource; its id contains non-hex characters |
| aws-docs/01-securityhub-control-failed-fsbp-cloudtrail2.json | https://docs.aws.amazon.com/securityhub/latest/userguide/sample-control-findings.html#sample-finding-fsbp | FAILED CloudTrail.2, per-standard finding (FSBP) |
| aws-docs/01-securityhub-control-failed-pci-dss-v321-cloudtrail2.json | same page, #sample-finding-pcidss-v321 | The same trail's PCI DSS finding: one resource, two standards |
| aws-docs/01-securityhub-control-failed-cis-v5-ec2-7.json | same page, #sample-finding-cis-5 | FAILED EC2.7 on the account in us-west-1 |
| aws-docs/01-securityhub-control-failed-cis-v3-ec2-7.json | same page, #sample-finding-cis-3 | FAILED EC2.7 on the same account in us-east-1 |
| aws-docs/01-securityhub-asff-compliance-fragment-not-available.txt | https://docs.aws.amazon.com/securityhub/latest/userguide/asff-top-level-attributes.html (Compliance) | A `Compliance` attribute with status NOT_AVAILABLE and its reason. A fragment, not a document: the test places it on a documented finding |
| aws-docs/05-securityhub-cli-get-findings-pci-dss.json | https://docs.aws.amazon.com/cli/latest/reference/securityhub/get-findings.html (example 1) | GetFindings output with a `NextToken`; a legacy ARCHIVED finding without `SecurityControlId` |
| aws-docs/05-securityhub-cli-get-findings-cis-critical.json | same page (example 2) | A legacy FAILED finding without `SecurityControlId`; its id contains a stray space as published |
| aws-docs/05-securityhub-cli-batch-get-security-controls.json | https://docs.aws.amazon.com/cli/latest/reference/securityhub/batch-get-security-controls.html | BatchGetSecurityControls output, both controls ENABLED. One test sets ACM.1's status to DISABLED, the other value the API defines |
| aws-docs/secretsmanager-get-secret-value.json | https://docs.aws.amazon.com/secretsmanager/latest/apireference/API_GetSecretValue.html (Examples) | GetSecretValue response. Tests replace `SecretString` with the connector's own value |
| aws-docs/secretsmanager-put-secret-value.json | https://docs.aws.amazon.com/secretsmanager/latest/apireference/API_PutSecretValue.html (Examples) | PutSecretValue response |
| aws-docs/dynamodb-put-item.json | https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_PutItem.html (Examples) | PutItem response: an empty object |
| aws-docs/dynamodb-update-item-return-values-none.json | https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_UpdateItem.html (second example, `ReturnValues: NONE`) | UpdateItem response: an empty object |
| aws-docs/dynamodb-get-item.json | https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_GetItem.html (Examples) | GetItem response. Tests replace `Item` with the connector's own item |
| aws-docs/dynamodb-delete-item.json | https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_DeleteItem.html (Examples) | DeleteItem response |
| aws-docs/dynamodb-error-resource-not-found.json | https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Programming.Errors.html | DynamoDB's error body shape (`__type`, `message`). Tests use the same shape with ConditionalCheckFailedException and the message the same page gives for it ("The conditional request failed") |
| aws-docs/organizations-list-accounts-for-parent.json | https://docs.aws.amazon.com/organizations/latest/APIReference/API_ListAccountsForParent.html (Examples) | Two accounts under an organisational unit |
| aws-docs/organizations-list-organizational-units-for-parent.json | https://docs.aws.amazon.com/organizations/latest/APIReference/API_ListOrganizationalUnitsForParent.html (Examples) | Two organisational units under the root. As published, the units carry no `Id`, only an `Arn`; the connector takes the id from the ARN |
| aws-docs/lambda-function-url-event.json | https://docs.aws.amazon.com/lambda/latest/dg/urls-invocation.html (request payload) | A Function URL request event, payload format 2.0. Tests replace its headers and body with a ComplyTrain trigger |
| aws-docs/cloudformation-custom-resource-create.json | https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/crpg-ref.html (Create example) | A custom resource Create request. Tests point `ResponseURL` at a local server |
| aws-docs/cloudformation-custom-resource-delete.json | same page (Delete example) | A custom resource Delete request |

## From the AWS SDK's documented examples

| File | Source | What it shows |
|---|---|---|
| aws-docs/assurance-get-environment-single-account.json | The "Get a governance environment" example of `GetEnvironmentCommand` in `@aws-sdk/client-assurance` 3.1189.0 (`dist-types/commands/GetEnvironmentCommand.d.ts`, Apache-2.0; AWS generates these examples from the service's documented API examples). Copied verbatim 2027-01-01 | A SINGLE_ACCOUNT environment of account 111122223333 with no `regions` (every Region). The tests send it as the protocol does (CBOR, timestamps as tag 1 epoch seconds). For the cases the example does not show, they set the fields the API defines to its other values: `environmentScope` ORGANIZATION with `organizationalUnitIds`, and `regions` |

## Captured from the sandbox account

AWS documents no example `GetControlStatus` response for AWS Assurance, so these were captured from ComplyTrain's connectors sandbox account by `scripts/capture-assurance.ts` (read-only `GetControlStatus`; the exact Smithy RPC v2 CBOR bytes AWS sent, base64-encoded). They contain no account id or ARN. Captured 2026-12-30, environment in eu-west-1, framework `AWS:NIST-SP-800-53` version `R5`.

| File | What it shows |
|---|---|
| sandbox/assurance-get-control-status-nist-ac-17-2-not-applicable.cbor.b64 | AC-17(2) after one assessment: status NOT_APPLICABLE, every requirement `not_applicable` with Assurance's rationale |
| sandbox/assurance-get-control-status-nist-au-2-not-assessed.cbor.b64 | AU-2 never assessed: status NOT_ASSESSED, every requirement `unable_to_assess` |

The `StartAssessment` reference (https://docs.aws.amazon.com/assurance/latest/APIReference/API_StartAssessment.html) gives no example response. Its one response element is `assessmentId` (String); the tests answer `{"assessmentId": "1798621456494"}`, the id the sandbox's assessment of AC-17(2) returned, encoded as CBOR. Errors use the protocol's error shape (`__type`, `message`) with AccessDeniedException (403) and ResourceNotFoundException (404) from the Errors sections of that page and of API_GetControlStatus.html.

## Answers taken from API reference text rather than an example

The API references give no example body for these, so the tests use what the reference states:

| Answer | Source |
|---|---|
| StartConfigRulesEvaluation succeeds with "an HTTP 200 response with an empty HTTP body" | https://docs.aws.amazon.com/config/latest/APIReference/API_StartConfigRulesEvaluation.html (Response Elements) |
| StartConfigRulesEvaluation's LimitExceededException ("thrown if an evaluation is in progress or if you call the StartConfigRulesEvaluation API more than once per minute") and NoSuchConfigRuleException, HTTP 400 | same page (Errors) |
| GetFindings' LimitExceededException (HTTP 429, throttling) and InvalidAccessException (HTTP 401) | https://docs.aws.amazon.com/securityhub/1.0/APIReference/API_GetFindings.html (Errors) |
| GetItem without a matching item returns no `Item` element | https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_GetItem.html |
| GetSecretValue's ResourceNotFoundException ("Secrets Manager can't find the resource that you asked for.") | https://docs.aws.amazon.com/secretsmanager/latest/apireference/API_GetSecretValue.html (Errors) |
| ListAccountsForParent's AccessDeniedException ("You don't have permissions to perform the requested operation.") | https://docs.aws.amazon.com/organizations/latest/APIReference/API_ListAccountsForParent.html (Errors) |
| BatchGetSecurityControls' `SecurityControls[]` and `UnprocessedIds[]` (`SecurityControlId`, `ErrorCode`, `ErrorReason`), where `NOT_FOUND` "has been deprecated and replaced by the RESOURCE_NOT_FOUND value" | https://docs.aws.amazon.com/securityhub/1.0/APIReference/API_BatchGetSecurityControls.html (Response Syntax) and API_UnprocessedSecurityControl.html |
| CreateSchedule answers `{"ScheduleArn": "string"}` (Response Syntax) | https://docs.aws.amazon.com/scheduler/latest/APIReference/API_CreateSchedule.html |
| Invoke with InvocationType Event answers status 202 | https://docs.aws.amazon.com/lambda/latest/api/API_Invoke.html (Response Elements) |
