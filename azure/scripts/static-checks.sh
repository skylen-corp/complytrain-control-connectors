#!/bin/sh
# The install's static checks, each in the pinned container image of its tool, so they run the same
# on a laptop and in CI and need no Azure credentials:
#
#   bicep      builds template/connector.bicep, fails when template/connector.json (the ARM template
#              the Deploy to Azure button opens) is not what it compiles to, and lints it; a linter
#              warning fails like an error
#   terraform  fmt -check, then init without a backend and validate
#   tflint     with the azurerm ruleset (terraform/.tflint.hcl)
#   checkov    on the Terraform module and the Bicep template; every skip carries its reason inline
#
# The sources are mounted read-only and copied inside each container, so nothing (a lock file, a
# plugin cache) is written into the working tree.
set -eu

here=$(cd "$(dirname "$0")/.." && pwd)

# Pinned by digest, as in CI: a new image under the same tag can change what a check reports.
AZURE_CLI_IMAGE=mcr.microsoft.com/azure-cli:2.89.1@sha256:f2e73db53c04ca82a675f1ecaa7051c42886932d45656789f90038673a42db9a
BICEP_VERSION=v0.50.24
TERRAFORM_IMAGE=hashicorp/terraform:1.17.3@sha256:6d6999dfef9c3b8c2e2b34bd13cd8c5f856b17565933d505c62add4893891a0f
TFLINT_IMAGE=ghcr.io/terraform-linters/tflint:v0.66.0@sha256:65b9944a9274c4989492c1d79998c2801664bf8a55fddb4bd3a9e6d73a006ddc
CHECKOV_IMAGE=bridgecrew/checkov:3.4.15@sha256:acd111fb24e3d81856817aa2fbd113f39f0d40fcc895fb7670e5421731a053bc

step() {
  printf '\n== %s\n' "$1"
}

step "bicep build, up-to-date check and lint ($BICEP_VERSION)"
docker run --rm -v "$here:/src:ro" --entrypoint bash "$AZURE_CLI_IMAGE" -c "
  set -euo pipefail
  az bicep install --version $BICEP_VERSION >/dev/null 2>&1
  cp -r /src/template /work
  cd /work
  az bicep build --file connector.bicep --outfile /tmp/connector.json 2>/tmp/build.log || { cat /tmp/build.log; exit 1; }
  if grep -q . /tmp/build.log; then cat /tmp/build.log; echo 'bicep build reported warnings' >&2; exit 1; fi
  # The image has neither diff nor cmp; the Python the Azure CLI runs on shows the difference.
  if ! python3 -c 'import sys; sys.exit(open(sys.argv[1]).read() != open(sys.argv[2]).read())' /src/template/connector.json /tmp/connector.json; then
    python3 -c 'import difflib, sys; sys.stdout.writelines(list(difflib.unified_diff(open(sys.argv[1]).readlines(), open(sys.argv[2]).readlines(), sys.argv[1], sys.argv[2]))[:80])' /src/template/connector.json /tmp/connector.json
    echo 'template/connector.json is not what template/connector.bicep compiles to: run az bicep build --file template/connector.bicep --outfile template/connector.json' >&2
    exit 1
  fi
  az bicep lint --file connector.bicep >/tmp/lint.log 2>&1 || { cat /tmp/lint.log; exit 1; }
  if grep -q . /tmp/lint.log; then cat /tmp/lint.log; echo 'bicep lint reported findings' >&2; exit 1; fi
  echo 'connector.json is current; build and lint are clean.'
"

step "terraform fmt, init and validate"
docker run --rm -v "$here:/src:ro" --entrypoint sh "$TERRAFORM_IMAGE" -c '
  set -eu
  mkdir /work && cp -r /src/terraform /src/template /work/
  cd /work/terraform
  terraform fmt -check -diff -recursive
  terraform init -backend=false -input=false -no-color >/dev/null
  terraform validate -no-color
'

step "tflint"
# tflint downloads its azurerm ruleset (pinned in terraform/.tflint.hcl) from GitHub releases, which
# rate-limits anonymous requests; a GITHUB_TOKEN in the environment (CI's job token) is passed on.
docker run --rm -e GITHUB_TOKEN -v "$here:/src:ro" --entrypoint sh "$TFLINT_IMAGE" -c '
  set -eu
  mkdir /work && cp -r /src/terraform /src/template /work/
  cd /work/terraform
  tflint --init >/dev/null
  tflint --format compact
  echo "tflint found nothing."
'

step "checkov"
docker run --rm -v "$here:/src:ro" --entrypoint sh "$CHECKOV_IMAGE" -c '
  set -eu
  mkdir /work && cp -r /src/terraform /src/template /work/
  cd /work
  checkov --directory terraform --framework terraform --compact --quiet
  checkov --directory template --framework bicep --compact --quiet
'

printf '\nAll static checks passed.\n'
