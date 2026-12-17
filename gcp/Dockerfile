# The ComplyTrain control connector for Google Cloud: one image for the worker
# job and the webhook receiver service. Build the bundle first
# (`npm run build -w @complytrain/control-connector-gcp`), then `docker build gcp`.
#
# Distroless Node.js 24 on Debian 13, pinned by digest: no shell, no package
# manager, and the nonroot user (uid 65532).
# checkov:skip=CKV_DOCKER_2:Cloud Run ignores a Dockerfile HEALTHCHECK. The job runs to completion; the receiver service gets Cloud Run's default TCP startup probe on PORT.
FROM gcr.io/distroless/nodejs24-debian13:nonroot@sha256:5fdb66b60fd1637afb585b529db7d4a3c58df77d6deecae93e6fb918844497fe

LABEL org.opencontainers.image.title="complytrain-gcp-connector" \
      org.opencontainers.image.description="Reads Security Command Center findings and reports them to ComplyTrain" \
      org.opencontainers.image.source="https://github.com/skylen-corp/complytrain-control-connectors" \
      org.opencontainers.image.licenses="Apache-2.0"

WORKDIR /app
COPY dist/connector.mjs dist/LICENSE dist/THIRD-PARTY-NOTICES.txt /app/

# The distroless nonroot user, by number so the runtime need not resolve the name.
USER 65532:65532

ENTRYPOINT ["/nodejs/bin/node", "/app/connector.mjs"]
CMD ["check"]
