# ComplyTrain control connectors

Connectors that run in **your own cloud account** and report the results of security checks, and the vulnerabilities your cloud already detects, to [ComplyTrain](https://complytrain.net). ComplyTrain uses the reports as evidence for your controls (for example ISO/IEC 27001:2022 Annex A).

This repository is public so that your security team can read exactly what runs in your account and what it sends.

## How it works

- **ComplyTrain holds no credentials for your cloud.** The connector runs in your account with a read-only identity that you deploy and control. It pushes signed reports to ComplyTrain; ComplyTrain never calls your cloud's APIs.
- **The cloud evaluates, the connector transports.** Check results come from your cloud provider's own security service (on AWS, Security Hub CSPM). The connector reads those results and reports them; it does not change any resource.
- **You decide the scope.** You choose which accounts, organisational units and regions the connector reads, and which ComplyTrain controls it reports on. You can pause, revoke or uninstall it at any time.

## What is sent to ComplyTrain

Only to your organisation's own ComplyTrain API address (`https://<your-organisation>.api.complytrain.net`), over HTTPS:

| Request | When | Content |
|---|---|---|
| Enrollment | Once, at first start | The single-use enrollment token, your cloud account id, the connector version and, in webhook mode, the connector's trigger URL. The answer is the signing secret, which the connector stores in your cloud's secret store. |
| Work list | Each run | Nothing but the signed request. The answer lists the checks due and any "re-evaluate now" requests. |
| Control report | For each due check | How many resources were examined and how many passed; for each failure, the resource identifier (for example an ARN), the check id and the provider's reason; when the provider last evaluated. |
| Vulnerability snapshot | After each scan | For each affected resource (for example a container image): its identifier, type, region, name, image digest and tags; for each vulnerability: its id (CVE or advisory), severity and CVSS, and the affected package name, version and fixed version. |

Every report is limited to what is listed here. Nothing else from your account is sent: no resource contents, no configuration beyond the failure reasons, no credentials.

## Security of the exchange

- **Signed requests.** Every request after enrollment is signed with HMAC-SHA-384 over the method, path, timestamp, a single-use nonce and the exact body. ComplyTrain refuses an unsigned, altered, replayed or stale request. A trigger ComplyTrain sends is verified by any signature it carries in a version the connector knows (HMAC-SHA-384, -512 or -256), so it keeps working when ComplyTrain withdraws an algorithm.
- **The secret never travels through a link or a person.** The install link carries only a single-use enrollment token with a short lifetime. The connector exchanges it for the secret once and keeps the secret in your secret store.
- **Triggers are verified.** In webhook mode, ComplyTrain's "re-evaluate now" trigger is signed the same way, and the connector verifies it. A trigger only tells the connector to fetch its work list; the connector never acts on the trigger's content.
- **Retries are safe.** Each report carries an idempotency key derived from the check it answers, so a retried report is never counted twice.
- **No runtime dependencies.** The core uses only Node.js built-in modules.

## Repository layout

```
core/    the protocol, written once for every platform: enrollment, work list,
         request signing, trigger verification, idempotent retries, the
         check-engine interface and the routing catalogue
aws/     the AWS connector: a Security Hub CSPM check engine, two Lambda
         functions and the CloudFormation template that installs them
```

Setup, permissions and behaviour of each connector are in its own README: [AWS](aws/README.md).

The **routing catalogue** maps each ComplyTrain implementation to the provider checks that answer it. A ComplyTrain control states a cloud-neutral objective and has one implementation (recipe) per cloud and service check; the work ComplyTrain hands a connector names the implementation it was scheduled from, and the connector routes on that code, never on the control's. Implementation codes belong to ComplyTrain: when a provider check is replaced, only the catalogue changes, never your controls, their history or their mappings.

## Releases

Each part is released on its own tag:

- `core-vX.Y.Z`: the core, as an npm package tarball on the GitHub Release, with a `SHA256SUMS` file.
- `aws-vX.Y.Z`: the AWS connector's Lambda bundle and CloudFormation template, in the public bucket `complytrain-connectors-<region>` of each release region (eu-north-1, eu-west-1, eu-central-1; another region is added on request), and the Terraform module.
- `azure-vX.Y.Z`: the Azure connector's Function App package and ARM template, in the public container `https://complytrainconnectors.blob.core.windows.net/azure/`, and the Terraform module.
- `gcp-vX.Y.Z`: the Google Cloud connector's image, `ghcr.io/skylen-corp/complytrain-gcp-connector:<version>`, and the Terraform module.

Each release workflow (`.github/workflows/release-*.yml`) checks that the tag matches the package version and that the tagged commit is on main, tests and builds, publishes, and creates the GitHub Release with the files' SHA-256 checksums. A published version is never replaced; the bundles are built reproducibly, so a release can be run again and checks that what is published is what it built. The buckets, the storage account and the publishing identities, which sign in from GitHub Actions without stored keys, are in `distribution/`.

The core declares the **protocol version** it speaks (`PROTOCOL_VERSION`); Protocol changes are additive, so a connector on an older protocol version keeps working.

## Development

Requires Node.js 24.7 or later.

```
npm ci
npm run typecheck
npm test
npm run build
```

The core's behaviour against the real ComplyTrain API is tested in ComplyTrain's own test suite, which runs a pinned core release against the application.

## Reporting a vulnerability

Please report security issues privately through [GitHub's private vulnerability reporting](https://github.com/skylen-corp/complytrain-control-connectors/security/advisories/new), not in a public issue.

## Licence

[Apache License 2.0](LICENSE)
