# Sources of the test fixtures

The Google Cloud connector's tests give the connector's real Google client libraries (`@google-cloud/security-center`, `@google-cloud/secret-manager`, `@google-cloud/firestore-api`, `@google-cloud/run`, through google-gax's REST transport) and a real google-auth-library `OAuth2Client` holding a preset access token. Only the HTTP exchange with Google is replaced: a local server (`test/support/replay.ts`) answers with Google's own documented example responses. The libraries still build the requests, encode and decode the JSON, retry and paginate.

## Licences

- **cloud.google.com documentation.** Every page used carries Google's footer: "Except as otherwise noted, the content of this page is licensed under the Creative Commons Attribution 4.0 License, and code samples are licensed under the Apache 2.0 License" (https://developers.google.com/site-policies). Every fixture here is a code sample (an example request or response), so Apache-2.0 applies.
- **google/rpc/code.proto** (https://github.com/googleapis/googleapis/blob/master/google/rpc/code.proto), Apache-2.0. Used only for the meaning and HTTP mapping of status codes; nothing is copied from it.

## Files

Copied verbatim: HTML tags stripped and entities decoded. Where a published example is not valid JSON as a whole, the fixture is the valid object inside it, as noted. Retrieved 2026-12-17.

| File | Source | What it shows |
|---|---|---|
| google-docs/scc-finding-sha-api-key-apis-unrestricted.json | https://cloud.google.com/chronicle/docs/ingestion/default-parsers/collect-security-command-center-findings (first sample log, its `findings` object) | An ACTIVE Security Health Analytics finding, category API_KEY_APIS_UNRESTRICTED, on a project, with `eventTime`, `description` and `parentDisplayName` "Security Health Analytics" |
| google-docs/scc-finding-sha-open-firewall-muted.json | same page (second sample log, its `findings` object) | An ACTIVE OPEN_FIREWALL finding with `mute: "MUTED"`. The published sample lacks one comma, after `"parent": "organizations/595779152576/sources/SOURCE_ID"`; it was added, nothing else changed |
| google-docs/scc-list-findings-result-threat.json | https://cloud.google.com/security-command-center/docs/how-to-api-list-findings (ListFindings result example) | One `listFindingsResults` entry: a THREAT finding and its `resource` with `gcpMetadata`. Tests use the documented `resource` around their own findings |
| google-docs/securitycentermanagement-sha-service.json | https://cloud.google.com/security-command-center/docs/how-to-use-security-health-analytics (REST response of enabling a module) | A `SecurityCenterService` for security-health-analytics with `effectiveEnablementState` and its `modules`. GET returns the same resource (reference below). Tests set the service's and modules' states to the values the reference defines |
| google-docs/secretmanager-access-secret-version.json | https://cloud.google.com/secret-manager/docs/access-secret-version (REST response) | AccessSecretVersion response. Tests replace `name` and `payload` with the connector's own version and data; the documented `dataCrc32c` belongs to the documented data and is dropped with it |
| google-docs/secretmanager-add-secret-version.json | https://cloud.google.com/secret-manager/docs/add-secret-version (REST response) | AddSecretVersion response: the new `SecretVersion`. Tests replace `name` |
| google-docs/google-api-error-resource-exhausted.json | https://cloud.google.com/apis/design/errors (HTTP mapping example) | Google's JSON error body: `error.code`, `message`, `status`, `details`. Tests use the same shape with other statuses (below). The page's other example contains comments and is not JSON |

## Answers taken from API reference text rather than an example

The references give no example body for these, so the tests build them from what the reference states:

| Answer | Source |
|---|---|
| ListFindings answers `{ listFindingsResults[], nextPageToken, totalSize }`, and `listFindingsResults[].resource.gcpMetadata.folders[]` holds `resourceFolder` and `resourceFolderDisplayName` (also shown by the Chronicle page's sample above) | https://cloud.google.com/security-command-center/docs/reference/rest/v2/organizations.sources.findings/list and its ListFindingsResponse |
| The Security Health Analytics service is read with GET `v1/{name}`, `name` = `{organizations,folders,projects}/*/locations/*/securityCenterServices/security-health-analytics`, answering a SecurityCenterService; states `ENABLED`, `DISABLED`, `INHERITED`, `INGEST_ONLY` | https://cloud.google.com/security-command-center/docs/reference/security-center-management/rest/v1/folders.locations.securityCenterServices/get and the resource page `folders.locations.securityCenterServices` (the organization and project methods are the same) |
| TestIamPermissions answers `{ permissions[] }`, the subset of the asked permissions the caller holds | https://cloud.google.com/secret-manager/docs/reference/rest/v1/projects.secrets/testIamPermissions |
| Firestore GetDocument answers a Document (`name`, `fields`, `createTime`, `updateTime`); Commit answers `{ writeResults[{ updateTime }], commitTime }` | https://cloud.google.com/firestore/docs/reference/rest/v1/projects.databases.documents/get, .../documents/commit, .../projects.databases.documents (Document) |
| A write with Precondition `exists: false` requires that "the target document must not exist"; `updateTime` requires it "must exist and have been last updated at that time". The tests answer the first with ALREADY_EXISTS (409) and the second with FAILED_PRECONDITION (400), the codes code.proto defines for "the entity that a client attempted to create already exists" and for a request the system's state rejects. The connector treats ALREADY_EXISTS, FAILED_PRECONDITION and NOT_FOUND alike as a lost race, so it does not depend on which one Firestore returns | https://cloud.google.com/firestore/docs/reference/rest/v1/Precondition; code.proto |
| GetDocument of a missing document fails with NOT_FOUND (404) | https://cloud.google.com/firestore/docs/reference/rest/v1/projects.databases.documents/get; code.proto |
| Cloud Run jobs.run answers a long-running Operation (`name`, `done`) | https://cloud.google.com/run/docs/reference/rest/v2/projects.locations.jobs/run |
| `versions/latest` "is an alias to the most recently created SecretVersion"; a secret without versions answers NOT_FOUND. A disabled or destroyed version cannot be accessed ("You won't be able to access a secret version after you have disabled the version"); the documentation does not name the status, and the tests use FAILED_PRECONDITION. The connector treats NOT_FOUND and FAILED_PRECONDITION alike: the secret holds no usable version | https://cloud.google.com/secret-manager/docs/reference/rest/v1/projects.secrets.versions/access; https://cloud.google.com/secret-manager/docs/disable-secret-version |
| PERMISSION_DENIED (403) "if the user does not have permission to access the resource or parent, regardless of whether or not it exists"; INVALID_ARGUMENT (400), UNAVAILABLE (503), INTERNAL (500), RESOURCE_EXHAUSTED (429) as mapped by code.proto | https://cloud.google.com/apis/design/errors; code.proto |
| Security Command Center not activated for a parent: the tests answer FAILED_PRECONDITION. The documentation does not name the status | the connector's own choice, recorded here so a capture can confirm or correct it |

The `message` texts in the tests' error answers are illustrative. The connector never branches on a message, only on the status; it quotes the message in what it reports.
