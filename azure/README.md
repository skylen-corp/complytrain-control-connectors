# ComplyTrain control connector for Azure

The connector reads your **Microsoft Defender for Cloud** recommendations and **Azure Policy** compliance and reports them, signed, to your ComplyTrain organisation as evidence for your controls. It runs in one of your subscriptions as a small Function App, installed with the Deploy to Azure template (Bicep, compiled to an ARM template) or, if you manage Azure with Terraform, with the Terraform module in [`terraform/`](terraform/). ComplyTrain never receives Azure credentials and never calls Azure.

- [Before you install](#before-you-install)
- [Install](#install)
- [Parameters](#parameters)
- [Install with Terraform](#install-with-terraform)
- [How "Re-evaluate now" reaches the connector](#how-re-evaluate-now-reaches-the-connector)
- [What the connector reads, and how it counts](#what-the-connector-reads-and-how-it-counts)
- [What a re-check can and cannot force](#what-a-re-check-can-and-cannot-force)
- [Permissions, and why each is needed](#permissions-and-why-each-is-needed)
- [What the template creates](#what-the-template-creates)
- [Operating the connector](#operating-the-connector)
- [Uninstall](#uninstall)
- [Development](#development)

## Before you install

- **One install covers a management group.** The connector reads the management group you name, with every nested group and subscription, through Azure Resource Graph. To cover the whole tenant, name the tenant root group.
- **Where it runs.** The Function App runs in a subscription you choose (the *host subscription*), in a resource group the install creates. The template is deployed at a management group that holds both the management group it reads and the host subscription; the tenant root group always does.
- **Defender for Cloud** must be enabled on the subscriptions you want assessed. Its free foundational CSPM tier produces the recommendations the connector reads.
- **Who installs.** The person or pipeline that installs needs, at the management group the template is deployed at, the right to deploy there and to create role assignments and a custom role (Owner, or Contributor with User Access Administrator), and Contributor on the host subscription.
- **Resource providers.** The host subscription needs `Microsoft.Web`, `Microsoft.Storage`, `Microsoft.KeyVault`, `Microsoft.OperationalInsights`, `Microsoft.Insights` and, for the enrollment step, `Microsoft.ContainerInstance` registered. Azure registers them during the deployment when the installer may; otherwise register them first (`az provider register --namespace …`).
- **The enrollment step's temporary resources.** Azure runs the install's enrollment step as a deployment script, in a container instance with a temporary storage account that uses shared-key access. An Azure Policy that denies such storage accounts (or container instances) in the host resource group blocks the install; exempt that resource group for the install.
- **Public Azure only.** The connector runs in Azure's public cloud, not in Azure Government or Azure operated by 21Vianet.

## Install

1. In ComplyTrain, open **Reporting systems**, choose **Connect a cloud**, then Microsoft Azure and **Deploy to Azure**. Enter the management group to read (and optionally the subscriptions to narrow it to), the host subscription, the region and the trigger mode. ComplyTrain creates the producer and shows a Deploy to Azure link, the values to paste and a **single-use enrollment token**. The link never holds the token.
2. Open the link. The Azure portal opens the custom deployment for the template; choose the management group to deploy at and paste the values, the token into `enrollmentToken`. Create the deployment.

While it deploys, the connector **enrolls**: the template writes the token into the install's Key Vault, then its enrollment step asks the Function App to present the token to ComplyTrain once. The connector receives its signing secret and stores it in the same vault; the token is then spent. If ComplyTrain refuses the token (used, expired or revoked) or cannot be reached, the deployment fails and its error shows ComplyTrain's reason. Azure does not roll a deployment back: fix the cause (for a refused or expired token, issue a new one) and deploy again with the same values.

The deployment's outputs show the **secret's fingerprint** (SHA-256). ComplyTrain shows the same fingerprint for the producer, so you can check that the connector holds the secret ComplyTrain issued.

The enrollment token lives 15 minutes unless your organisation set a longer lifetime in ComplyTrain. If it expires before the deployment enrolls, issue a new one.

## Parameters

| Parameter | Meaning |
|---|---|
| `apiUrl` | Your organisation's ComplyTrain API origin, e.g. `https://acme.api.complytrain.net`. |
| `producerCode` | The producer ComplyTrain created for this connector. |
| `enrollmentToken` | The single-use token. A secure parameter: Azure does not show or log it. |
| `triggerMode` | `poll` (default) or `webhook`; see below. |
| `managementGroupId` | The management group the connector reads (its id, not its display name). Default: the one the template is deployed at. |
| `subscriptionIds` | Subscriptions in that management group to read. Empty (default): all of them. |
| `location` | Region of the connector's resources. Default: the deployment's region. |
| `hostSubscriptionId` | The subscription the connector runs in. Required: a management group deployment has no subscription of its own. |
| `hostResourceGroupName` | The resource group created there (default `complytrain-connector`). One install per resource group; deploying again with the same values updates it. |
| `recheckWaitSeconds` | After starting an Azure Policy evaluation scan for a re-check, how long to wait before reading and reporting (60–3600, default 900). |
| `logRetentionInDays` | How long the connector's logs are kept (30–730, default 90). |
| `allowPolicyEvaluation` | Whether the connector may start Azure Policy evaluation scans (default `true`); see [What a re-check can and cannot force](#what-a-re-check-can-and-cannot-force). |
| `packageUri` | The Function App package. The default is this release's; change it only to run a build of your own. |

`managementGroupId` and `subscriptionIds` are the boundary of what the connector reads. A ComplyTrain control bound to a target outside them is reported as **not assessed**, never read.

## Install with Terraform

The module in [`terraform/`](terraform/) installs the same resources, with the same permissions, as the template; a test (`test/terraform-drift.test.ts`) fails whenever the two differ. Install one or the other, not both. Everything else in this README applies to both: read *parameter* as *variable* (`apiUrl` is `api_url`, and so on). The host subscription is the azurerm provider's subscription; the management group to read must contain it.

It needs Terraform 1.11 or later (the enrollment token is a write-only argument, so it is never stored in the Terraform state), the `hashicorp/azurerm` provider 5.16 or later within 5.x and `azure/azapi` 2.14 or later within 2.x (it writes the token into the vault through Resource Manager and deploys the package, addressing both by their full resource ids; without a provider block of its own it signs in the way azurerm does, from the `ARM_*` environment variables or the Azure CLI). The identity that runs Terraform needs the permissions of [Before you install](#before-you-install): Contributor on the host subscription, and User Access Administrator (or Owner) on the management group it reads, where the module creates role assignments and a custom role. With shared-key access off on the module's storage account, configure the azurerm provider with `storage_use_azuread = true`.

### Example

In ComplyTrain, open **Reporting systems**, choose **Connect a cloud**, Microsoft Azure and the Terraform option. ComplyTrain shows the module block to use, with a fresh single-use enrollment token.

```hcl
provider "azurerm" {
  subscription_id     = "00000000-0000-0000-0000-000000000000" # the host subscription
  storage_use_azuread = true
  features {}
}

variable "enrollment_token" {
  type      = string
  sensitive = true
}

module "complytrain_connector" {
  source = "git::https://github.com/skylen-corp/complytrain-control-connectors.git//azure/terraform?ref=azure-v1.0.0"

  api_url             = "https://acme.api.complytrain.net"
  producer_code       = "azure-prod"
  enrollment_token    = var.enrollment_token
  trigger_mode        = "poll"
  management_group_id = "contoso-platform"
  location            = "westeurope"

  # Optional: narrow what the connector reads.
  # subscription_ids = ["11111111-1111-1111-1111-111111111111"]
}

output "complytrain_secret_fingerprint" {
  value = module.complytrain_connector.secret_fingerprint
}
```

Pass the token from the environment rather than writing it into a file: `TF_VAR_enrollment_token='ctet_…' terraform apply`. Each release of the module is the git tag `azure-v<version>`; the module runs that release's Function App package, the same one the template of that release runs.

### Inputs

| Variable | Type | Default | Meaning |
|---|---|---|---|
| `api_url` | string | required | Your organisation's ComplyTrain API origin. |
| `producer_code` | string | required | The producer ComplyTrain created for this connector. |
| `enrollment_token` | string, sensitive | required | The single-use token. Write-only: Terraform writes it into the vault and keeps only a 48-bit prefix of its SHA-256 hash, to notice a new token. |
| `trigger_mode` | string | `poll` | `poll` or `webhook`. |
| `management_group_id` | string | required | The management group the connector reads. |
| `subscription_ids` | list(string) | `[]` | Subscriptions in it to read. Empty: all of them. |
| `location` | string | required | Region of the connector's resources. |
| `resource_group_name` | string | `complytrain-connector` | The resource group the module creates in the provider's subscription. |
| `recheck_wait_seconds` | number | `900` | As `recheckWaitSeconds` (60–3600). |
| `log_retention_in_days` | number | `90` | As `logRetentionInDays` (30–730). |
| `allow_policy_evaluation` | bool | `true` | As `allowPolicyEvaluation`. |
| `package_uri` | string | this release's | As `packageUri`. |

The variables validate their values (the token's form, the API origin, GUIDs), so a malformed value fails at `terraform plan`.

### Outputs

| Output | Meaning |
|---|---|
| `secret_fingerprint` | SHA-256 of the signing secret. ComplyTrain shows the same fingerprint for the producer. |
| `function_app_name` | The Function App that runs the connector. Its logs are in the Application Insights resource next to it. |

### Enrollment

The module runs the template's enrollment step (`template/enroll.sh`, as a deployment script). If ComplyTrain refuses the token or cannot be reached, `terraform apply` fails with the reason. Terraform rolls nothing back: fix the cause (for a refused or expired token, set `enrollment_token` to a new one) and apply again; the step runs again until it succeeds.

The template's enrollment step runs on every deployment, and the connector does nothing for a token it already used. The module's runs again only when `enrollment_token`, `api_url`, `producer_code` or `trigger_mode` changes, because a Terraform plan must not change on every run. That is the one intended difference between the two installs besides the inputs Terraform cannot default (`management_group_id`, `location`).

**Re-enroll** (a revoked secret, a changed trigger mode): issue a new token in ComplyTrain, set `enrollment_token` to it (and `trigger_mode` to the new mode, if it changes) and apply. Changing `trigger_mode` without a new token fails at the enrollment with that explanation; set it back, or apply it together with a new token.

## How "Re-evaluate now" reaches the connector

When someone presses **Re-evaluate now** in ComplyTrain, the request has to reach the connector. Choose how with `triggerMode`:

| | `poll` (default) | `webhook` |
|---|---|---|
| How | The connector asks ComplyTrain for work every minute. | ComplyTrain calls the Function App's `/api/trigger` endpoint at once. The connector also asks for work every 15 minutes, for scheduled checks and for any call that did not arrive. |
| Inbound endpoint | None used. | A public HTTPS endpoint. It acts only on a request signed with the connector's secret, at most five minutes old, whose single-use nonce it has not seen; anything else is refused with HTTP 401. An accepted call only makes the connector fetch its work list from ComplyTrain; its content is never acted on. |
| Delay | Up to a minute. | Seconds. |

ComplyTrain records the trigger mode at enrollment. To change it, issue a new enrollment token and deploy again (or apply) with the new token and the new mode together.

The Function App also has an `/api/enroll` endpoint, which the install's enrollment step calls. It takes no input: it enrolls with the token the install stored, exactly as the next run would, and answers only the producer code and the secret's fingerprint, never the secret.

## What the connector reads, and how it counts

Each Azure implementation of a ComplyTrain control is one Defender for Cloud recommendation: `AZ-<assessment key>`, for example `AZ-21300918-b2e3-0346-785f-c77ff57d243b`. Where Defender for Cloud computes the recommendation from a built-in Azure Policy definition, the implementation reads that definition's compliance too. What an implementation reads depends on the target it is bound to in ComplyTrain, always within the install's scope:

| The target names | The connector reads |
|---|---|
| nothing | every subscription in the install's scope |
| `azure_management_group` | the subscriptions under that management group, nested groups included |
| `azure_subscription` | that subscription only |

For a control due in ComplyTrain, the connector reports:

- **examined**: the resources Defender for Cloud (and Azure Policy) reached a verdict on;
- **passed**: those that are healthy, or compliant;
- for each failure, the resource (its Azure resource id) and the reason Defender for Cloud or Azure Policy gives;
- **when Azure evaluated** what is reported, where Azure says: Azure Policy records when it evaluated each state; Defender for Cloud records only when a status last *changed*, so for a Defender-only control no evaluation time is reported.

| Azure says | The connector reports |
|---|---|
| Defender for Cloud: Healthy | Passed. |
| Defender for Cloud: Unhealthy | Failed, with Defender for Cloud's description and cause. |
| Defender for Cloud: NotApplicable | Not counted: Defender for Cloud did not examine the resource. |
| Azure Policy: Compliant / NonCompliant | Passed / failed. A resource assigned the definition more than once fails when any assignment finds it non-compliant. |
| Azure Policy: Exempt, Unknown, Conflict and the like | Not counted: Azure Policy did not decide. |
| Both read for one control | One verdict per resource: failed if either fails. |
| **Nothing at all** | **Not assessed, never passed**, with the reason (for example, nothing the recommendation checks exists in scope). |

Only Azure resources are counted. Defender for Cloud also assesses AWS and GCP resources through its multicloud connectors; ComplyTrain's AWS and GCP connectors read those.

## What a re-check can and cannot force

The connector reports what Azure holds when it reads. Whether a re-check can make Azure evaluate again first depends on the service. From Microsoft's documentation:

- **Defender for Cloud cannot be asked to evaluate a recommendation again.** No API does it. Microsoft documents that recommendations have "different compliance evaluation intervals, which can range from every few minutes to every few days" ([Defender for Cloud FAQ](https://learn.microsoft.com/en-us/azure/defender-for-cloud/faq-general)) and that after a remediation "it can take several minutes for the recommendation status to update" ([Remediate recommendations](https://learn.microsoft.com/en-us/azure/defender-for-cloud/implement-security-recommendations)). A re-check of a Defender-only control therefore reports Defender for Cloud's latest result at once, and says that no fresh evaluation was possible.
- **Azure Policy can be asked to scan.** An on-demand evaluation scan can be started for a subscription or a resource group, not for one definition and not for a management group; it runs asynchronously and Microsoft gives no duration for it ([Get compliance data](https://learn.microsoft.com/en-us/azure/governance/policy/how-to/get-compliance-data), [Trigger Subscription Evaluation](https://learn.microsoft.com/en-us/rest/api/policyinsights/policy-states/trigger-subscription-evaluation)). For a re-check of a control with a policy definition, the connector starts a scan of each subscription in scope, waits `recheckWaitSeconds`, then reads and reports. The scan evaluates every policy assigned there, not just the one definition.
- **Starting a scan needs a permission no read-only role has** (`Microsoft.PolicyInsights/policyStates/triggerEvaluation/action`). The install grants it with a custom role of that one action, unless `allowPolicyEvaluation` is off. Without it, or where Azure refuses a scan, the re-check is answered at once with the current result and the connector's log says why.
- **A fresh scan does not refresh Defender for Cloud.** A recommendation computed from a policy follows that policy's compliance on Defender for Cloud's own schedule. A control that reads both can therefore show a fresh policy verdict next to an older Defender for Cloud status; the report keeps the older evaluation time, so it never looks fresher than its stalest part.

Scheduled checks in ComplyTrain run when their occurrence is due, not whenever Azure's results change.

## Permissions, and why each is needed

The Function App's managed identity, at the management group it reads:

| Role | Why |
|---|---|
| Reader | Read resources and Azure Policy compliance through Resource Graph and Policy Insights. |
| Security Reader | Read Defender for Cloud assessments. |
| `ComplyTrain connector policy evaluation <install id>` (custom, only with `allowPolicyEvaluation`) | Start Azure Policy evaluation scans for re-checks. Its only action is `Microsoft.PolicyInsights/policyStates/triggerEvaluation/action`; it changes no resource. |

On the install's own resources:

| Role | Resource | Why |
|---|---|---|
| Storage Blob Data Owner | the storage account | Flex Consumption keeps the deployed package in a blob container the app reads with its identity. |
| Storage Queue Data Contributor | the storage account | The work queue and the app's own delayed wake-ups. |
| Storage Table Data Contributor | the storage account | The run lease, trigger nonces and waiting re-checks. |
| Key Vault Secrets Officer | the Key Vault | Read the enrollment token, keep the signing secret. |
| Monitoring Metrics Publisher | Application Insights | Send telemetry with the app's identity (local authentication is off). |

Nothing in the install can change any of your other resources. The enrollment step runs without an identity.

## What the template creates

In the host resource group, named `…-<install id>` where the install id is derived from the host subscription and resource group:

| Resource | Purpose |
|---|---|
| Function App on the Flex Consumption plan (Linux, Node.js 24, 512 MB, at most 10 instances) | The connector: the minute's poll or the 15-minute sweep, the queue worker, the trigger and enroll endpoints. HTTPS only, TLS 1.2, no publishing passwords. |
| Storage account | The deployed package, the state table and the work queue (with its poison queue `connector-work-poison` for a message that failed five times). Shared-key access off: only Microsoft Entra identities are authorized. |
| Key Vault | The enrollment token (`enrollment-token`) and the signing secret (`connector-credentials`). Azure RBAC only; soft delete 7 days, purge protection off so an uninstall can remove it; every access is logged to the workspace. |
| Log Analytics workspace and Application Insights | The connector's logs, kept `logRetentionInDays`. |
| Deployment script `complytrain-enrollment` | The enrollment step. Azure runs it in a container instance with a temporary storage account and deletes both when the run succeeds; after a failed run it keeps them, for troubleshooting, until the script resource expires an hour later. |

At the management group it reads: the role assignments above and the custom role.

Typical cost is a few euros a month or less: a short Function App run every minute (poll) or every 15 minutes (webhook) on the Flex Consumption plan, a few storage operations per run, one vault and the logs.

## Operating the connector

- **Logs.** Each run writes one JSON line per event to Application Insights (`traces`): reports sent, items not assessed and why, re-checks requested or not possible, refusals.
- **Pause.** Disable the producer in ComplyTrain; the connector's requests are then refused and it reports nothing. Or stop the Function App.
- **Re-enroll** (a revoked secret, a changed trigger mode): issue a new token in ComplyTrain and deploy again with it (or apply). The same token again changes nothing.
- **Change the scope.** Deploy again (or apply) with other `managementGroupId` / `subscriptionIds`. A new management group gets the role assignments; remove those at the old one as under [Uninstall](#uninstall).

## Uninstall

**Template.** Deleting the resource group removes the connector, but not what the template created at the management group, so remove that first:

```sh
principal=$(az functionapp identity show -g complytrain-connector -n <functionAppName> --query principalId -o tsv)
scope=/providers/Microsoft.Management/managementGroups/<managementGroupId>
az role assignment delete --assignee "$principal" --scope "$scope"
az role definition list --custom-role-only true --scope "$scope" --query "[?starts_with(roleName, 'ComplyTrain connector policy evaluation')].roleName" -o tsv
az role definition delete --name "<that role name>" --scope "$scope"
az group delete -n complytrain-connector
az keyvault purge --name <the vault's name, ct-kv-…>
```

Purging the vault is needed only to install again into the same resource group within 7 days: a soft-deleted vault keeps its name until then. Then remove or disable the producer in ComplyTrain, after which ComplyTrain refuses the connector's secret.

**Terraform.** Run `terraform destroy` (or remove the module and apply). It removes everything the module created, the role assignments and custom role included. The azurerm provider purges the soft-deleted vault on destroy by default (`features { key_vault { purge_soft_delete_on_destroy = true } }`). Then remove or disable the producer in ComplyTrain.

## Development

```
npm ci
npm run typecheck -w @complytrain/control-connector-azure
npm test -w @complytrain/control-connector-azure
npm run build -w @complytrain/control-connector-azure       # azure/dist/released-package.zip and azure/dist/connector.json
npm run lint:static -w @complytrain/control-connector-azure # Docker: Bicep, Terraform, tflint, checkov
```

**Tests.** The connector's real Azure SDK clients are given an HTTP client that replays Microsoft's documented example responses from azure-rest-api-specs and Microsoft Learn (`test/support/replay.ts`, sources in `test/fixtures/SOURCES.md`); the SDKs still build, authorize, parse, retry and page. ComplyTrain is played by a local server that checks every signature (`core/test/support/complytrain-stand-in.ts`).

**Static checks.** `scripts/static-checks.sh` runs, from pinned container images and without Azure credentials: `az bicep build` (which must reproduce `template/connector.json` exactly) and `az bicep lint` with warnings as failures; `terraform fmt -check`, `init -backend=false` and `validate`; `tflint` with the azurerm ruleset (`terraform/.tflint.hcl`); and `checkov` on the module and the Bicep template. A check the install does not meet is skipped next to the resource, with the reason (`#checkov:skip=…` in Terraform, `// checkov:skip=…` in Bicep).

**The template.** `template/connector.bicep` and its modules are the source; `template/connector.json` is what they compile to and what the Deploy to Azure link opens. After changing Bicep, run `az bicep build --file template/connector.bicep --outfile template/connector.json` (Bicep v0.50.24).

**The two installs stay identical.** `test/terraform-drift.test.ts` reads `connector.json` and the module as written (no Terraform, no Azure) and fails on any difference in resources, conditions, properties, app settings, role assignments, role definitions, dependencies, inputs or outputs. A construct either side uses that it does not know how to compare fails it too. The few intended differences are listed, with their reasons, in `ACCEPTED` in `test/support/install-drift.ts`, and each must still occur.

**The routing catalogue** (`catalogue/azure-security-controls.json`) routes one ComplyTrain implementation per built-in, generally available Defender for Cloud recommendation about Azure resources: the implementation code is `AZ-` and the assessment key, so it cannot collide with another cloud's or a tenant's own codes. Microsoft publishes no complete list of recommendations with their assessment keys outside the Security API, so the generator reads that API's answer: `az rest --method get --url "https://management.azure.com/providers/Microsoft.Security/assessmentMetadata?api-version=2025-05-04" > metadata.json`, then `node azure/scripts/generate-catalogue.ts --from metadata.json`. The file records the source and the date it was retrieved.

**Release.** The template and the module name the package `https://complytrainconnectors.blob.core.windows.net/azure/<version>/released-package.zip`; the compiled template is published next to it as `azure/<version>/connector.json` and `azure/latest/connector.json`, and the module is the git tag `azure-v<version>`. `test/terraform-drift.test.ts` keeps the default package version in step with the package version. The workflow `release-azure.yml` publishes them when the tag `azure-v<version>` is pushed (the storage account and the publishing identity are `distribution/azure/`).
