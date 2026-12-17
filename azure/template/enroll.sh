#!/bin/bash
# The install's enrollment step, run by the template's deployment script and by the Terraform
# module's: it asks the Function App to enroll with ComplyTrain and fails the install with
# ComplyTrain's reason when it cannot.
#
# The Function App answers:
#   200  enrolled; the answer carries the producer code and the secret's fingerprint
#   422  failed for a reason waiting does not fix (a refused token, an unreachable ComplyTrain,
#        a broken configuration)
# Anything else means the app is not ready yet: its code is still being deployed, or its roles on
# the vault and storage have not reached Azure's authorization caches (which takes minutes). The
# step asks again every ENROLL_RETRY_SECONDS (15) until ENROLL_DEADLINE_SECONDS (1200) have passed.
set -euo pipefail

: "${ENROLL_URL:?ENROLL_URL is not set}"
deadline=$(( $(date +%s) + ${ENROLL_DEADLINE_SECONDS:-1200} ))
answer=$(mktemp)
status=000

while :; do
  # The endpoint waits for a running worker to finish before it enrolls, up to two minutes.
  status=$(curl --silent --show-error --output "$answer" --write-out '%{http_code}' \
    --request POST --header 'Content-Length: 0' --max-time 240 "$ENROLL_URL") || status=000
  case "$status" in
    200)
      jq --compact-output '{secretFingerprint, producerCode, triggerMode}' "$answer" > "${AZ_SCRIPTS_OUTPUT_PATH:-/dev/stdout}"
      echo "Enrolled with ComplyTrain as producer $(jq --raw-output .producerCode "$answer")."
      exit 0
      ;;
    422)
      echo "The connector could not enroll with ComplyTrain: $(jq --raw-output '.reason // "no reason given"' "$answer")" >&2
      exit 1
      ;;
  esac
  if [ "$(date +%s)" -ge "$deadline" ]; then
    echo "The connector's enroll endpoint did not become ready in time (last answer: HTTP $status $(head -c 500 "$answer" 2>/dev/null))." >&2
    exit 1
  fi
  sleep "${ENROLL_RETRY_SECONDS:-15}"
done
