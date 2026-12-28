# OpenStor Server v1.0.0

This is the first stable OpenStor server release. It provides the canonical
OpenStor S3 and Admin APIs, native IAM/OIDC identity, and the FS, Erasure, and
static-endpoint distributed Erasure storage backends.

## Highlights

- Standard S3 API with AWS SigV4, versioning, Object Lock/event hold, lifecycle,
  RestoreObject, conditional writes, modern S3 checksums, and multipart upload
  integrity validation.
- Static distributed Erasure and multiple server pools, healing, bucket quota,
  replication, ILM remote tier, and persistent Webhook notifications.
- Native IAM, STS, service accounts, OIDC, local master keys, SSE-S3, SSE-C,
  and local object encryption.
- Admin APIs, Console backend support, and the canonical `openstor` server
  binary and container image.
- Dependency pins use the OpenStor SDK `v8.0.2-0.20261227005821-16355978ebdf`
  and OpenStor Kits `v1.0.0`.

## Compatibility and upgrade

OpenStor `v1.0.0` is a greenfield release and does not import legacy MinIO or
OtterIO configuration, metadata formats, or wire compatibility layers. Use the
matched `openstor-cli` `v1.0.0` release for the supported CLI and Console
workflows. Container images are published under immutable release tags, and
registry aliases are promoted separately after publication.

## Verification

Release candidates require successful main Go, lint, release-checks, and
four-node S3 E2E workflows on the exact tagged commit. Packaged publication is
bound to the official paired CLI/server acceptance evidence and unchanged
draft artifacts and image digests.
