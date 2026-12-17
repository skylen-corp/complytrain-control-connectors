# Sources of the test fixtures

The Azure connector's tests give the connector's real Azure SDK clients (`@azure/arm-resourcegraph`, `@azure/arm-policyinsights`, `@azure/keyvault-secrets`, `@azure/data-tables`, `@azure/storage-queue`) an HTTP client that replays Microsoft's own documented example responses (`test/support/replay.ts`). The SDKs still build, authorize, send, parse, retry and page their requests; only the HTTP exchange with Azure is replayed. ComplyTrain itself is the core package's stand-in server (`core/test/support/complytrain-stand-in.ts`).

## Licences

- **azure-rest-api-specs** (https://github.com/Azure/azure-rest-api-specs): MIT. Its examples are the request and response samples the Azure REST API reference on Microsoft Learn is generated from.
- **Microsoft Learn** (https://learn.microsoft.com): documentation under CC-BY-4.0, code samples under MIT (https://github.com/MicrosoftDocs/azure-docs, LICENSE and LICENSE-CODE). The one fixture from Learn is a code sample.

## Files

Copied verbatim from azure-rest-api-specs at commit `8f4f87d181650c69b2d7206407980d315827ce40`, retrieved 2026-12-17. Each file is byte-for-byte the one at the path below; the prefix of the local name says which service it belongs to.

| File | Source (under `specification/`) | What it shows |
|---|---|---|
| azure-rest-api-specs/security-ListAssessments_example.json | `security/resource-manager/Microsoft.Security/Security/stable/2025-05-04/examples/Assessments/ListAssessments_example.json` | Defender for Cloud assessments of a subscription, Healthy and Unhealthy, with their status, resource details and metadata. The tests carry them as Resource Graph rows of the `securityresources` table, which is the same assessment resource |
| azure-rest-api-specs/security-ListAssessmentsMetadata_example.json | `security/resource-manager/Microsoft.Security/Security/stable/2025-05-04/examples/AssessmentsMetadata/ListAssessmentsMetadata_example.json` | Recommendation metadata: built-in and custom, with and without a policy definition. Input of the catalogue generator's tests |
| azure-rest-api-specs/resourcegraph-ResourcesMgBasicQuery.json | `resourcegraph/resource-manager/Microsoft.ResourceGraph/ResourceGraph/stable/2024-04-01/examples/ResourcesMgBasicQuery.json` | A Resource Graph query at management group scope and its answer envelope. Tests put the documented assessments in its `data` |
| azure-rest-api-specs/resourcegraph-ResourcesFirstPageQuery.json | `resourcegraph/resource-manager/Microsoft.ResourceGraph/ResourceGraph/stable/2024-04-01/examples/ResourcesFirstPageQuery.json` | The first page of a paged answer, with `$skipToken` |
| azure-rest-api-specs/resourcegraph-ResourcesNextPageQuery.json | `resourcegraph/resource-manager/Microsoft.ResourceGraph/ResourceGraph/stable/2024-04-01/examples/ResourcesNextPageQuery.json` | The request for a next page with `$skipToken`, and its answer |
| azure-rest-api-specs/policyinsights-PolicyStates_QueryManagementGroupScope.json | `policyinsights/resource-manager/Microsoft.PolicyInsights/PolicyInsights/stable/2024-10-01/examples/PolicyStates_QueryManagementGroupScope.json` | Latest policy states at management group scope, compliant and non-compliant |
| azure-rest-api-specs/policyinsights-PolicyStates_QueryManagementGroupScopeNextLink.json | `policyinsights/resource-manager/Microsoft.PolicyInsights/PolicyInsights/stable/2024-10-01/examples/PolicyStates_QueryManagementGroupScopeNextLink.json` | The next page of those states, fetched through `@odata.nextLink` |
| azure-rest-api-specs/policyinsights-PolicyStates_QuerySubscriptionScope.json | `policyinsights/resource-manager/Microsoft.PolicyInsights/PolicyInsights/stable/2024-10-01/examples/PolicyStates_QuerySubscriptionScope.json` | Latest policy states of one subscription |
| azure-rest-api-specs/policyinsights-PolicyStates_TriggerSubscriptionEvaluation.json | `policyinsights/resource-manager/Microsoft.PolicyInsights/PolicyInsights/stable/2024-10-01/examples/PolicyStates_TriggerSubscriptionEvaluation.json` | Starting an evaluation scan of a subscription: 202 with the `location` of its status |
| azure-rest-api-specs/keyvault-GetSecret-example.json | `keyvault/data-plane/Secrets/stable/2026-04-01/examples/GetSecret-example.json` | Get Secret. Tests replace `value` with the connector's own value |
| azure-rest-api-specs/keyvault-SetSecret-example.json | `keyvault/data-plane/Secrets/stable/2026-04-01/examples/SetSecret-example.json` | Set Secret |
| azure-rest-api-specs/tables-TableInsertEntity.json | `cosmos-db/data-plane/Tables/stable/2019-02-02/examples/TableInsertEntity.json` | Insert Entity. The tests answer `Prefer: return-no-content` with its 204 and ETag |
| azure-rest-api-specs/tables-TableQueryEntities.json | `cosmos-db/data-plane/Tables/stable/2019-02-02/examples/TableQueryEntities.json` | Query Entities. Tests replace `value` with the connector's own entities |
| azure-rest-api-specs/tables-TableQueryEntityWithPartitionAndRowKey.json | `cosmos-db/data-plane/Tables/stable/2019-02-02/examples/TableQueryEntityWithPartitionAndRowKey.json` | Get Entity by partition and row key. Tests replace its properties with the connector's own |
| azure-rest-api-specs/tables-TableUpdateEntity.json | `cosmos-db/data-plane/Tables/stable/2019-02-02/examples/TableUpdateEntity.json` | Update Entity: 204 with the new ETag |
| azure-rest-api-specs/tables-TableDeleteEntity.json | `cosmos-db/data-plane/Tables/stable/2019-02-02/examples/TableDeleteEntity.json` | Delete Entity: 204 |
| learn/storage-queue-put-message-response.xml | https://learn.microsoft.com/en-us/rest/api/storageservices/put-message (Response body), retrieved 2026-12-17 | Put Message's `QueueMessagesList` answer, with its message id, pop receipt and visibility time |

## Answers taken from API reference text rather than an example

The references give no example body for these, so the tests use what the reference states:

| Answer | Source |
|---|---|
| An assessment status `code` is Healthy, Unhealthy or NotApplicable, with an optional `cause`, `description` and `statusChangeDate` | https://learn.microsoft.com/en-us/rest/api/defenderforcloud/assessments/list (AssessmentStatusResponse, AssessmentStatusCode) |
| Resource Manager errors carry `{ "error": { "code", "message" } }`; a missing role answers 403 `AuthorizationFailed` | https://learn.microsoft.com/en-us/azure/azure-resource-manager/troubleshooting/common-deployment-errors and https://learn.microsoft.com/en-us/rest/api/policyinsights/policy-states/trigger-subscription-evaluation (ErrorResponse) |
| Resource Graph throttling: 429 with `x-ms-user-quota-remaining` and `x-ms-user-quota-resets-after`; `x-ms-tenant-subscription-limit-hit: true` when a tenant-wide query was cut to the subscription limit | https://learn.microsoft.com/en-us/azure/governance/resource-graph/concepts/guidance-for-throttled-requests and https://learn.microsoft.com/en-us/azure/governance/resource-graph/concepts/work-with-data |
| Key Vault answers a request without a token with 401 and a `WWW-Authenticate: Bearer authorization="…", resource="…"` challenge | https://learn.microsoft.com/en-us/azure/key-vault/general/authentication-requests-and-responses |
| Key Vault errors carry `{ "error": { "code", "message" } }`: 404 `SecretNotFound` for a missing secret, 403 `Forbidden` without access | https://learn.microsoft.com/en-us/azure/key-vault/general/authentication-requests-and-responses (Error responses) and https://learn.microsoft.com/en-us/rest/api/keyvault/secrets/get-secret/get-secret (KeyVaultError) |
| Table storage errors carry `{ "odata.error": { "code", "message": { "lang", "value" } } }`: 409 `EntityAlreadyExists`, 404 `ResourceNotFound`, 412 `UpdateConditionNotSatisfied`, with the messages the error code list gives | https://learn.microsoft.com/en-us/rest/api/storageservices/table-service-error-codes and https://learn.microsoft.com/en-us/rest/api/storageservices/status-and-error-codes2 |
