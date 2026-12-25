<div align="center">

[![OpenStor — S3-compatible object storage](./.github/openstor-banner.svg)](https://github.com/openstor/openstor)

# OpenStor

[openstor.dev](https://openstor.dev) · [Documentation](https://openstor.dev/topics/)


[![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](./LICENSE)
[![Go](https://img.shields.io/badge/Go-1.27.5-00ADD8.svg?logo=go&logoColor=white)](./go.mod)
[![Go checks](https://github.com/openstor/openstor/actions/workflows/go.yml/badge.svg)](https://github.com/openstor/openstor/actions/workflows/go.yml)
[![Release](https://github.com/openstor/openstor/actions/workflows/release.yml/badge.svg)](https://github.com/openstor/openstor/actions/workflows/release.yml)

English · [简体中文](./README_zh_CN.md)

</div>

OpenStor is an independently maintained, S3-compatible object storage server.

It provides FS and Erasure backends, static-endpoint distributed Erasure, multiple Server Pools, standard S3 with AWS SigV4, versioning, Object Lock, lifecycle and `<Days>` `RestoreObject`, Admin v3, native IAM, service accounts, OIDC, Replication, ILM remote tiers, Webhook-only persistent notifications, `listen-notification`, and local SSE-S3/SSE-C encryption.

OpenStor is a greenfield project derived from Apache-licensed object-storage code. It is not affiliated with, endorsed by, or sponsored by any upstream project. Original copyright notices and attribution remain in [`LICENSE`](./LICENSE), [`NOTICE`](./NOTICE), and [`CREDITS`](./CREDITS).

## Quick Start

Set non-default credentials, then start a single-node server with Docker:

```sh
export OPENSTOR_ROOT_USER=openstor-admin
OPENSTOR_ROOT_PASSWORD="$(openssl rand -hex 32)"
export OPENSTOR_ROOT_PASSWORD
docker run --rm \
  -p 127.0.0.1:9000:9000 -p 127.0.0.1:9001:9001 \
  -e OPENSTOR_ROOT_USER -e OPENSTOR_ROOT_PASSWORD \
  -v /mnt/data:/data \
  openstor/openstor:latest server --console-address ":9001" /data
```

Port `9000` serves the S3 API and port `9001` serves the Admin API in split-listener mode. The S3 API accepts AWS SigV4 only.

## Installation

### Docker

The server container image is published as `openstor/openstor` and `ghcr.io/openstor/openstor`.

```sh
docker pull ghcr.io/openstor/openstor:latest
```

To use a host data directory:

```sh
docker run --rm \
  -p 127.0.0.1:9000:9000 \
  -e OPENSTOR_ROOT_USER -e OPENSTOR_ROOT_PASSWORD \
  -v /mnt/data:/data \
  openstor/openstor:latest server /data
```

Set `OPENSTOR_ROOT_USER` and `OPENSTOR_ROOT_PASSWORD` from your saved deployment credentials before starting. For secret files, a non-root Compose profile, and container security details, see [Docker security](./README_DOCKER_SECURITY.md).

### Build from Source

Install Git, Make, and Go 1.27.5 or newer. Build and run:

```sh
git clone https://github.com/openstor/openstor.git
cd openstor
make build
mkdir -p "$HOME/openstor-data"
./openstor server "$HOME/openstor-data"
```

Release binaries are named `openstor-<os>-<arch>` and are verified with `openstor-<TAG>-checksums.txt`.

## Configuration

### Management listener

By default the S3 API and Admin API share the listener bound to `--address`. To expose Admin on a dedicated listener, use `--console-address`.

```sh
openstor server --address ":9000" --console-address ":9001" /data
```

The management listener serves `/openstor/admin/v3/...`. Browser access is provided by the independent `openstor-console` application in the OpenStor CLI repository; the server does not embed a web UI.

### Dedicated TLS certificates for the Admin listener

The S3 listener and the management listener can use independent TLS keypairs and CA trust.

- The S3 listener always uses `--certs-dir`; the management listener uses `--console-certs-dir` when supplied.

```sh
openstor server \
  --address ":9000" \
  --console-address ":9001" \
  --certs-dir /etc/openstor/certs/s3 \
  --console-certs-dir /etc/openstor/certs/console \
  /data
```

### Encryption and topology

- Local SSE-S3 uses `OPENSTOR_KMS_MASTER_KEY` in `KEY_ID:64_HEX_CHARS` form; SSE-C and SSE-S3 (`AES256`) are supported.
- SSE-KMS, external KMS services, Gateway backends, LDAP, external OPA, SigV2, etcd/CoreDNS federation, Disk Cache, and non-Webhook notification drivers are not part of OpenStor and are rejected.
- Erasure sets contain 4–16 drives. Static endpoints support standalone and distributed Erasure and multiple Server Pools. See [erasure coding](https://openstor.dev/topics/erasure/), [distributed deployment](https://openstor.dev/topics/distributed/), and [service limits](https://openstor.dev/topics/limits/).

## Verify

Use the root credentials configured at startup. Other S3 clients and the OpenStor CLI/SDK can target the S3 endpoint with SigV4; Admin operations use `/openstor/admin/v3/...`.

- [OpenStor CLI and Console](https://github.com/openstor/openstor-cli)
- [OpenStor Go SDK](https://github.com/openstor/openstor-sdk)

## Documentation

- [Documentation index](https://openstor.dev/topics/)
- [Docker guide](https://openstor.dev/topics/docker/)
- [Erasure coding](https://openstor.dev/topics/erasure/)
- [Distributed deployment](https://openstor.dev/topics/distributed/)
- [Users and IAM](https://openstor.dev/topics/multi-user/)
- [Temporary credentials (STS)](https://openstor.dev/topics/sts/)
- [Bucket notifications (Webhook)](https://openstor.dev/topics/notifications/)
- [Replication](https://openstor.dev/topics/replication/)
- [Versioning](https://openstor.dev/topics/versioning/)
- [Lifecycle](https://openstor.dev/topics/lifecycle/)
- [Retention](https://openstor.dev/topics/retention/)
- [Security](https://openstor.dev/topics/security/)
- [Contributing](./CONTRIBUTING.md)
- [Kubernetes and Helm chart](https://openstor.dev/topics/charts/)
- [Migration from MinIO](https://openstor.dev/topics/migrator/)
- [Release verification](./docs/releasing.md)

Historical release and review records are kept under `docs/releases/` and related evidence directories but are not part of current navigation or release archives.

## Contributing

Issues and pull requests are welcome at <https://github.com/openstor/openstor>. Read [CONTRIBUTING.md](./CONTRIBUTING.md) before submitting changes.

## License and provenance

OpenStor is licensed under the [Apache License, Version 2.0](./LICENSE). Attribution and third-party notices are retained in [`NOTICE`](./NOTICE) and [`CREDITS`](./CREDITS). "OpenStor" is a trademark of any upstream project; OpenStor is not affiliated with, endorsed by, or sponsored by any upstream project