# OpenStor documentation

[Project README](../README.md) · [简体中文](zh_CN/README.md)

OpenStor is the server; [OpenStor CLI and Console](https://github.com/openstor/openstor-cli) provide command-line and browser operations, and [OpenStor SDK](https://github.com/openstor/openstor-sdk) is the Go S3 client.

## Deployment and operations

- [Docker](docker/README.md) and the [secure Compose profile](../README_DOCKER_SECURITY.md)
- [Erasure coding](erasure/README.md), [storage classes](erasure/storage-class/README.md), and [distributed deployment](distributed/README.md)
- [Configuration](config/README.md) and [TLS certificates](tls/README.md)
- [Metrics](metrics/README.md), [Prometheus](metrics/prometheus/README.md), and [health checks](metrics/healthcheck/README.md)
- [Logging](logging/README.md), [debugging](debugging/README.md), and [service limits](openstor-limits.md)
- [Platform deployment guides](orchestration/README.md)

## Identity, encryption and object features

- [Users and IAM](multi-user/README.md), [administration](multi-user/admin/README.md), and [temporary credentials (STS)](sts/README.md)
- [Server-side encryption](security/README.md): local SSE-S3 and SSE-C only
- [Bucket notifications](bucket/notifications/README.md) (Webhook only) and [replication](bucket/replication/README.md)
- [Versioning](bucket/versioning/README.md), [lifecycle](bucket/lifecycle/README.md), [retention](bucket/retention/README.md), and [quota](bucket/quota/README.md)
- [Compression](compression/README.md) and [ILM remote tiers](bucket/lifecycle/README.md)

Feature availability depends on backend topology, configuration, and permissions.

## Security

- [Private vulnerability reporting and supported versions](../SECURITY.md)
- [Internal storage hardening](https://github.com/openstor/openstor/blob/main/docs/security/sn-2026-002-storage-hardening.md)
- [Container credentials and non-root storage permissions](../README_DOCKER_SECURITY.md)

## Development and release maintenance

- [Contributor's Guide](../CONTRIBUTING.md)
- [Build from source](../README.md#build-from-source)
- [Maintainer release guide](releasing.md)

Historical release and review records are preserved in place under `docs/releases/`, `docs/history/`, and related evidence directories and are not part of current navigation or release archives.
