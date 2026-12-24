# syntax=docker/dockerfile:1
ARG GO_VERSION=1.27.5-alpine3.24
FROM --platform=$BUILDPLATFORM golang:${GO_VERSION} AS builder

# Compile the supplied build context, including local edits, never remote main.
WORKDIR /src
ENV CGO_ENABLED=0 GO111MODULE=on
COPY go.mod go.sum ./
RUN go mod download
COPY . .

ARG TARGETOS=linux
ARG TARGETARCH
ARG VCS_REF=unknown
ARG VERSION
RUN set -eu; \
    if [ -n "${VERSION:-}" ]; then \
      LDFLAGS="$(OPENSTOR_BUILD_COMMIT="$VCS_REF" go run buildscripts/gen-ldflags.go "$VERSION")"; \
    else \
      LDFLAGS="$(OPENSTOR_BUILD_COMMIT="$VCS_REF" go run buildscripts/gen-ldflags.go)"; \
    fi; \
    GOOS="$TARGETOS" GOARCH="$TARGETARCH" go build \
      -tags kqueue -trimpath -buildvcs=false -ldflags "$LDFLAGS" -o /out/openstor .

FROM registry.access.redhat.com/ubi8/ubi-minimal:8.10
ARG VCS_REF=unknown
LABEL org.opencontainers.image.source="https://github.com/openstor/openstor" \
      org.opencontainers.image.title="OpenStor" \
      org.opencontainers.image.source="https://github.com/openstor/openstor" \
      org.opencontainers.image.revision="${VCS_REF}" \
      org.opencontainers.image.licenses="Apache-2.0"

ENV OPENSTOR_ACCESS_KEY_FILE=access_key \
    OPENSTOR_SECRET_KEY_FILE=secret_key \
    OPENSTOR_ROOT_USER_FILE=access_key \
    OPENSTOR_ROOT_PASSWORD_FILE=secret_key \
    OPENSTOR_KMS_MASTER_KEY_FILE=kms_master_key \
    OPENSTOR_SSE_MASTER_KEY_FILE=sse_master_key

EXPOSE 9000
COPY --from=builder /out/openstor /usr/bin/openstor
COPY CREDITS /licenses/CREDITS
COPY LICENSE /licenses/LICENSE
COPY NOTICE /licenses/NOTICE
COPY dockerscripts/docker-entrypoint.sh /usr/bin/docker-entrypoint.sh
RUN microdnf update --nodocs && \
    microdnf install curl ca-certificates shadow-utils util-linux --nodocs && \
    microdnf clean all && \
    chmod +x /usr/bin/openstor /usr/bin/docker-entrypoint.sh && \
    echo 'hosts: files mdns4_minimal [NOTFOUND=return] dns mdns4' >> /etc/nsswitch.conf

ENTRYPOINT ["/usr/bin/docker-entrypoint.sh"]
VOLUME ["/data"]
CMD ["openstor"]
