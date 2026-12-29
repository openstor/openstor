# RELEASE.2026-12-28T08-34-26Z

This is the OpenStor Server release RELEASE.2026-12-28T08-34-26Z. It provides
the canonical OpenStor S3 and Admin APIs, native IAM/OIDC identity, and the FS,
Erasure, and static-endpoint distributed Erasure storage backends.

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
- Dependency pins use the recorded OpenStor SDK and OpenStor Kits module
  pseudo-versions and tested commits; both libraries are internal and have no
  independent release tags or artifacts.

## Compatibility and upgrade

OpenStor Server RELEASE.2026-12-28T08-34-26Z is a greenfield release and does
not import legacy MinIO or OtterIO configuration, metadata formats, or wire
compatibility layers. Use the matched `openstor-cli` release
RELEASE.2026-12-28T08-34-26Z for command-line workflows and the independent
`openstor/dashboard` release for browser management.
Container images are published under immutable release tags, and registry
aliases are promoted separately after publication.

## Verification

Release candidates require successful main Go, lint, release-checks, and
four-node S3 E2E workflows on the exact tagged commit. Publication is bound to the official
triple draft acceptance evidence for dashboard, CLI and server, including
unchanged draft artifacts, platform image digests and identical SDK pins.
