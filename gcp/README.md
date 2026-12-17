# ComplyTrain control connector for Google Cloud

The connector reads your **Security Command Center** findings from **Security Health Analytics** and reports them, signed, to your ComplyTrain organisation as evidence for your controls. It runs in one of your Google Cloud projects as a Cloud Run job (and, in webhook mode, a small Cloud Run service), installed with the Terraform module in [`terraform/`](terraform/). It runs as a service account the module creates. ComplyTrain never receives Google credentials and never calls Google Cloud.

- [Before you install](#before-you-install)
- [Install](#install)
- [Inputs](#inputs)
- [Outputs](#outputs)
- [Enrollment](#enrollment)
- [How "Re-evaluate now" reaches the connector](#how-re-evaluate-now-reaches-the-connector)
- [What the connector reads, and how it counts](#what-the-connector-reads-and-how-it-counts)
- [What "Re-evaluate now" can and cannot do](#what-re-evaluate-now-can-and-cannot-do)
- [Permissions, and why each is needed](#permissions-and-why-each-is-needed)
- [What the module creates](#what-the-module-creates)
- [The image](#the-image)
- [Operating the connector](#operating-the-connector)
- [Uninstall](#uninstall)
- [Development](#development)

## Before you install

- **Security Command Center must be activated**, with **Security Health Analytics** enabled, for the organisation, folders or projects the connector reads. Any tier works (Standard, Premium, Enterprise); which detectors exist depends on the tier, and the connector reports a control whose detector your tier lacks as *not assessed*, with that reason. The install checks that it can read findings in every place it was installed to read, and fails with the reason if it cannot.
- **Choose a host project** for the connector's own resources (`project_id`): a security or tooling project is typical. The connector reads findings in other projects through the roles the module grants at the organisation, folders or projects you name; it needs nothing else in them.
- **Data residency.** If you activated Security Command Center with data residency, set `findings_location` to your location (`eu`, `us` or `me-central2`): findings are then served only by that location's regional endpoint, and the connector reads them there.
- **Who runs Terraform** needs, besides the permissions to create the resources below: to set IAM policy where the connector reads (organisation, folders or projects: for example Organization Administrator or Security Admin there), to act as the connector's service account when creating the scheduler job (Service Account User; the project Owner has it), and to read the connector's Firestore database (`roles/datastore.viewer` on the host project; Owner and Editor have it), because Terraform reads the install step's record from it.

## Install

1. In ComplyTrain, open the producers page and choose **Connect Google Cloud**. ComplyTrain creates the producer and shows the module call to use, holding your API address, the producer code and a **single-use enrollment token**. It never holds the signing secret.
2. Put the module call in your Terraform configuration, with the provider configured for the host project, and choose what the connector reads (`organization_id`, or `folder_ids` and `project_ids`) and the trigger mode.
3. Run `terraform apply`.

```hcl
provider "google" {
  project = "acme-security"
  region  = "europe-west3"
}

variable "complytrain_enrollment_token" {
  type      = string
  sensitive = true
}

module "complytrain_connector" {
  source = "git::https://github.com/skylen-corp/complytrain-control-connectors.git//gcp/terraform?ref=gcp-v1.0.0"

  api_url          = "https://acme.api.complytrain.net"
  producer_code    = "gcp-prod"
  enrollment_token = var.complytrain_enrollment_token
  trigger_mode     = "poll"

  organization_id = "595779152576"
  # Or read only some folders and projects instead of the whole organisation:
  # folder_ids  = ["1032183397765"]
  # project_ids = ["acme-prod"]

  project_id = "acme-security"
  region     = "europe-west3"
}

output "complytrain_secret_fingerprint" {
  value = module.complytrain_connector.secret_fingerprint
}
```

Pass the token from the environment rather than writing it into a file: `TF_VAR_complytrain_enrollment_token='ctet_…' terraform apply`. It needs Terraform 1.11 or later (the enrollment token is a write-only argument, so it is never stored in the Terraform state), `hashicorp/google` 8.12 or later within 8.x, `hashicorp/http` 3.6.3 or later within 3.x, `hashicorp/random` 3.9.1 or later within 3.x and `hashicorp/time` 0.14.2 or later within 0.x. Each release of the module is the git tag `gcp-v<version>`, and runs that release's image.

The enrollment token lives 15 minutes unless your organisation set a longer lifetime in ComplyTrain. If it expires before the apply enrolls, issue a new one in ComplyTrain.

## Inputs

| Variable | Type | Default | Meaning |
|---|---|---|---|
| `api_url` | string | required | Your organisation's ComplyTrain API origin, e.g. `https://acme.api.complytrain.net`. |
| `producer_code` | string | required | The producer ComplyTrain created for this connector. |
| `enrollment_token` | string, sensitive | required | The single-use token. Write-only: Terraform writes it into the module's secret and keeps only a prefix of its SHA-256 hash, to notice a new token. |
| `trigger_mode` | string | `poll` | `poll` or `webhook`; see [How "Re-evaluate now" reaches the connector](#how-re-evaluate-now-reaches-the-connector). |
| `organization_id` | string | `null` | The numeric organisation id. Without `folder_ids` and `project_ids`, the connector reads the whole organisation. ComplyTrain knows the install by this id; without it, by `project_id`. |
| `folder_ids` | list(string) | `[]` | Numeric folder ids. The connector reads the projects under them. |
| `project_ids` | list(string) | `[]` | Project IDs (not numbers) the connector reads. With `folder_ids`, it reads both. |
| `project_id` | string | required | The host project, where the module creates everything and enables the APIs it needs. |
| `region` | string | required | The region of the job, service, scheduler job and secret, e.g. `europe-west3`. |
| `image` | string | this release's image | The connector image; see [The image](#the-image). |
| `findings_location` | string | `global` | Where Security Command Center keeps your findings: `global`, or your data residency location (`eu`, `us`, `me-central2`). |
| `firestore_location` | string | `region` | The location of the connector's Firestore database, if your region is not a Firestore location. |
| `task_timeout_seconds` | number | `900` | How long one run of the job may take (600–3600). A run with work left starts the next run itself. |

`organization_id`, `folder_ids` and `project_ids` are the boundary of what the connector reads: the roles the module grants are granted there and nowhere else. A ComplyTrain control bound to a target outside them is reported as **not assessed**, never read. The variables validate their values, so a malformed value fails at `terraform plan`.

## Outputs

| Output | Meaning |
|---|---|
| `secret_fingerprint` | SHA-256 of the signing secret. ComplyTrain shows the same fingerprint for the producer, so you can check that the connector holds the secret ComplyTrain issued. |
| `job_name` | The worker Cloud Run job, in the host project and region. Its executions are the connector's runs; their logs show what each run reported. |

## Enrollment

The apply **enrolls** the connector: the worker job runs once (`worker enroll`, started by the job's `run_execution_token`), presents the token to ComplyTrain, receives its signing secret and adds it to the module's Secret Manager secret as a new version. The token is then spent. Before it presents the token, the step waits until the roles the apply granted are in effect (up to six minutes) and checks that it can read Security Command Center findings and Security Health Analytics' settings everywhere it was installed to read.

A Cloud Run execution cannot answer Terraform, so the step records its outcome in the connector's Firestore database, and the module reads that record back. If ComplyTrain refuses the token (used, expired or revoked), cannot be reached, or Security Command Center cannot be read, `terraform apply` fails with the reason in the error. Terraform rolls nothing back: the resources created so far stay, and the scheduler job is not created until the connector is enrolled. Fix the cause (for a refused or expired token, issue a new one in ComplyTrain and set `enrollment_token` to it) and run `terraform apply` again; after a failed step, every apply runs the step again until it succeeds. After it succeeded, an apply runs it only for a new token, `api_url`, `producer_code` or `trigger_mode`.

**Re-enroll** (a revoked secret, a changed trigger mode): issue a new token in ComplyTrain, set `enrollment_token` to it (and `trigger_mode` to the new mode, if it changes) and apply. The new token replaces the credentials. Changing `trigger_mode` without a new token fails at the enrollment with that explanation; the job and scheduler are then already configured for the new mode while ComplyTrain keeps the mode it enrolled, and the connector logs the mismatch on every run until you set `trigger_mode` back or apply it together with a new token.

## How "Re-evaluate now" reaches the connector

When someone presses **Re-evaluate now** in ComplyTrain, the request has to reach the connector. Choose how with `trigger_mode`:

| | `poll` (default) | `webhook` |
|---|---|---|
| How | Cloud Scheduler starts the job every minute, and the connector asks ComplyTrain for work. | ComplyTrain calls the connector's receiver service at once, which starts the job. Cloud Scheduler also starts it every 15 minutes, for scheduled checks and for any call that did not arrive. |
| Inbound endpoint | None. | A public Cloud Run service URL. It acts only on a request signed with the connector's secret, at most five minutes old, whose single-use nonce it has not seen; anything else is refused with HTTP 401. Even an accepted call only makes the connector fetch its work list from ComplyTrain; its content is never acted on. |
| Delay | Up to a minute, plus the job's start. | Seconds, plus the job's start. |

The receiver must be public because ComplyTrain calls it from outside Google Cloud, without Google credentials (`invoker_iam_disabled`). Its own service account may read the secret, record nonces and start the worker job, nothing else. An organisation policy can forbid public services by requiring the invoker IAM check (`constraints/run.managed.requireInvokerIam`, not enforced by default); where it is enforced, the webhook install fails when it creates the receiver, and `poll` is the mode to use.

ComplyTrain records the trigger mode at enrollment. To change it, issue a new enrollment token and apply it together with the new mode.

## What the connector reads, and how it counts

Each ComplyTrain control of the "Google Cloud security controls" pack (`gcp-security-controls`) is one Security Health Analytics detector, by its finding category: `GCP-OPEN_FIREWALL` is the category `OPEN_FIREWALL`. What a control reads depends on the target it is bound to in ComplyTrain, always within the install's scope:

| The target names | The connector reads |
|---|---|
| nothing (the organisation) | every organisation, folder and project the install reads |
| `gcp_folder` | that folder and the projects under it. An install of listed projects only does not read folders. |
| `gcp_project` | that project only: another project's failures are never reported against it. In an install of listed projects, only those. |
| both | that project, and only if it lies under that folder |

A folder or project outside the install's roots is read only if the roles the module granted reach it (it lies under a folder or organisation the install reads); where they do not, Google refuses and the control is **not assessed**, with that reason.

Security Health Analytics writes a finding only for a resource that **fails** its check, and sets the finding inactive once the resource is fixed or deleted, or the detector is turned off. It never lists the resources that pass. So, for a control due in ComplyTrain, the connector reads that detector's **active** findings in that scope and reports:

| Security Command Center says | The connector reports |
|---|---|
| An active finding | That resource failed, with the finding's description as the reason. |
| An active, muted finding | Still failed, noting that the finding is muted. Muting hides a finding, it does not fix the resource; record a tolerated failure as an exception in ComplyTrain, where it is evidence. |
| An inactive finding | Not counted: the resource was fixed or deleted, or the detector turned off. |
| A finding of the same category from another source | Not counted. |
| **No active finding**, and Security Health Analytics and the detector are both in effect there | **Passed**, as one examined resource: the organisation, folder or project itself (`//cloudresourcemanager.googleapis.com/projects/acme-prod`). The connector asks Security Center Management for the detector's *effective* state, which accounts for inheritance and for the tier active there. |
| **No active finding**, and the detector is disabled, not in your tier, or Security Health Analytics is off | **Not assessed, never passed.** The report says why. |
| Security Command Center not activated, or the connector may not read it there | **Not assessed**, with Google's reason. |

**When the result was detected.** A report says when Security Command Center last detected its oldest failure (the finding's `eventTime`), so it never looks fresher than its stalest part. A pass has no such time: Security Health Analytics records no time for a resource that passes.

**What a pass means.** Because passing resources are never listed, a pass says "no resource in this scope fails this detector, and the detector is running here", not "these N resources were checked and passed". The examined count of a pass is 1 per organisation, folder or project read; the examined count of a failure is the number of failing resources. For a target naming both a folder and a project, the connector checks that the project's failures lie under the folder (each finding names its resource's folders). With no failures, there is nothing to check that against, and the project's pass is reported.

## What "Re-evaluate now" can and cannot do

**It cannot start a scan.** Security Health Analytics scans on its own schedule: batch scans daily on Premium and Enterprise, and every 48 hours on Standard, plus real-time scans for some detectors when an asset changes. Google offers no API to start a scan. So for a re-check the connector reports the latest findings at once, with when they were last detected, and ComplyTrain shows "Google Cloud last evaluated at …", so a stale failure is not mistaken for a fix that did not work.

A result can differ from what you see after fixing something because:

- **A fixed resource stays failed until the next scan** of its detector sets the finding inactive (within minutes for real-time detectors, up to a day or two for batch-only ones).
- **Muted findings count as failed** in ComplyTrain, while the console's default view hides them.
- **Scheduled checks** in ComplyTrain run when their occurrence is due, not whenever Security Command Center changes.

## Permissions, and why each is needed

The worker's service account (`complytrain-w-<install id>`):

| Role | Where | Why |
|---|---|---|
| `roles/securitycenter.findingsViewer` | the organisation, or each folder and project in `folder_ids` and `project_ids` | List findings (`securitycenter.findings.list`). Read only. |
| `roles/securitycentermanagement.viewer` | the same | Read whether Security Health Analytics and each detector are in effect (`securitycentermanagement.securityCenterServices.get`), so that no findings can be told apart from a detector that is not running. Read only. |
| `roles/secretmanager.secretAccessor`, `roles/secretmanager.secretVersionAdder` | the module's secret only | Read the token or the credentials, and add the version that replaces them. It never deletes or disables a version. |
| `roles/datastore.user` | the host project, with an IAM condition limiting it to the connector's own Firestore database | The run lease, so runs never overlap, and the install record. |
| `roles/run.jobsExecutorWithOverrides` | the worker job only | Start its own next run when work is left over. Cloud Scheduler starts the job with this identity too. |

The receiver's service account (`complytrain-r-<install id>`, webhook mode only): `secretAccessor` on the secret, `datastore.user` on the connector's database (by the same condition), `jobsExecutorWithOverrides` on the worker job.

Nothing the module grants can change any of your other resources. Cloud Run sends the containers' output to Cloud Logging without a role.

## What the module creates

Everything in the host project, named `complytrain-…-<install id>` (a random id kept in the Terraform state, so two installs can share a project):

| Resource | Purpose |
|---|---|
| Enabled APIs | Cloud Run, Cloud Scheduler, Firestore, Secret Manager, Security Command Center, Security Center Management, IAM, Resource Manager. Left enabled on destroy, since other workloads may use them. |
| Service accounts (worker; receiver in webhook mode) | The connector's identities, as above. |
| IAM bindings | As above. |
| Secret Manager secret | The enrollment token until the install step adds the signing secret. Replicated only to `region`, encrypted with Google's default key. |
| Firestore database (native mode) | The run lease, the install record and trigger nonces; a TTL policy deletes each nonce once its five-minute window has passed. In `firestore_location` (default `region`). |
| Cloud Run job (worker) | Enrollment, reading findings, reporting. 1 vCPU, 512 MiB, one task, no retries (the next tick runs anyway). |
| Cloud Scheduler job | Starts the worker every minute (poll) or every 15 minutes (webhook), as the worker's service account. |
| Cloud Run service (receiver) | Webhook mode only. Scales to zero; at most two instances. |

Typical cost is small: a Cloud Run job execution of a few seconds every minute (poll) or every 15 minutes (webhook), a few Firestore reads and writes per run, one secret, and one scheduler job.

## The image

The job and the service run the connector image `ghcr.io/skylen-corp/complytrain-gcp-connector:<version>`: one ES module bundle of the connector on Google's distroless Node.js 24 image (Debian 13), pinned by digest, running as the unprivileged `nonroot` user, with no shell or package manager. The image carries the licence and the notices of every bundled package.

Cloud Run can run public images from **Artifact Registry**, **Docker Hub** and **GitHub Container Registry** directly; it caches Docker Hub and GitHub Container Registry images for up to an hour. Images in any other registry, and the same images under an organisation policy that restricts where images may come from, need an **Artifact Registry remote repository** in front of GitHub Container Registry, which Google also recommends for higher availability (https://cloud.google.com/run/docs/deploying#images). Create one and set `image` to the image's path through it, e.g. `europe-west3-docker.pkg.dev/acme-security/ghcr/skylen-corp/complytrain-gcp-connector:1.0.0`.

## Operating the connector

- **Logs.** Each run logs one JSON line per event (with a Cloud Logging `severity`) to the job's executions: reports sent, items not assessed and why, re-checks answered, refusals. In the console, open the job (`job_name`) and its **Logs** tab.
- **Pause.** Disable the producer in ComplyTrain; the connector's requests are then refused and it reports nothing. Or pause the scheduler job.
- **Re-enroll.** See [Enrollment](#enrollment).

## Uninstall

Run `terraform destroy` (or remove the module and apply). It removes everything the module created except the enabled APIs: the service accounts and their bindings, the job, scheduler job and service, the secret with all its versions, and the Firestore database. Then remove or disable the producer in ComplyTrain, after which ComplyTrain refuses the connector's secret.

## Development

```
npm ci
npm run typecheck -w @complytrain/control-connector-gcp
npm test -w @complytrain/control-connector-gcp
npm run build -w @complytrain/control-connector-gcp   # gcp/dist: the bundle, its licence and notices; runs its check
docker build -t complytrain-gcp-connector gcp          # after the build
```

**Tests.** The connector's real Google client libraries (through google-gax's REST transport) and a real google-auth-library client holding a preset access token talk to a local server that replays Google's documented example responses (`test/support/replay.ts`, sources and licences in `test/fixtures/SOURCES.md`); the libraries still build the requests, encode and decode them, retry and paginate. ComplyTrain is played by a local server that checks every signature (`core/test/support/complytrain-stand-in.ts`); the protocol itself is proven against the real application by ComplyTrain's contract test.

**Static checks.** CI runs `hadolint` on the Dockerfile and `terraform fmt -check`, `terraform validate`, `tflint` (with the Google ruleset, `terraform/.tflint.hcl`) and `checkov` on the module and the Dockerfile, from pinned container images; none needs Google credentials. A check the code does not meet is skipped next to it, with the reason (`checkov:skip=…`). To run them locally (Docker), from `gcp`:

```
docker run --rm -i hadolint/hadolint:v2.16.1 < Dockerfile
docker run --rm -v "$PWD/Dockerfile":/src/Dockerfile:ro bridgecrew/checkov:3.4.15 -f /src/Dockerfile --framework dockerfile --compact --quiet
cd terraform
docker run --rm -v "$PWD":/w -w /w hashicorp/terraform:1.17.3 fmt -check -diff -recursive
docker run --rm -v "$PWD":/w -w /w hashicorp/terraform:1.17.3 init -backend=false -input=false
docker run --rm -v "$PWD":/w -w /w hashicorp/terraform:1.17.3 validate
docker run --rm -v "$PWD":/data -w /data --entrypoint sh ghcr.io/terraform-linters/tflint:v0.66.0 -c 'tflint --init && tflint --format compact'
docker run --rm -v "$PWD":/tf bridgecrew/checkov:3.4.15 -d /tf --framework terraform --compact --quiet
```

**The routing catalogue** (`catalogue/gcp-security-controls.json`) routes one ComplyTrain control per Security Health Analytics detector: the control code is `GCP-` and the finding category (`GCP-OPEN_FIREWALL`), so it cannot collide with another pack's or a tenant's own codes. A route is narrowed by whichever of `gcp_folder` and `gcp_project` the bound target names (the core's `optionalDimensions`). The categories come from Google's Security Health Analytics findings reference (https://cloud.google.com/security-command-center/docs/concepts-vulnerabilities-findings); the file records the source and the date it was retrieved. Regenerate it with `npm run generate:catalogue -w @complytrain/control-connector-gcp` (or `node gcp/scripts/generate-catalogue.ts --from <saved page>`).

**Release.** The module names the image `ghcr.io/skylen-corp/complytrain-gcp-connector:<version>` (the `image` default in `terraform/variables.tf`), and is served from the git tag `gcp-v<version>`. Publishing the image is the release workflow's job (skylen-corp/complytrain#5525).
