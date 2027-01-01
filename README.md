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
  -e OPENSTOR_CONSOLE_PUBLIC_URL=http://127.0.0.1:9001 \
  -e OPENSTOR_CONSOLE_S3_PUBLIC_URL=http://127.0.0.1:9000 \
  -v /mnt/data:/data \
  ghcr.io/openstor/openstor:latest server --console-address ":9001" /data
```

Port `9000` serves S3/STS/internode/health/metrics and port `9001` serves the native management listener (Admin v3, embedded Console, OIDC, and runtime bootstrap). The S3 API accepts AWS SigV4 only.

## Installation

### Docker

The server container image is published as `ghcr.io/openstor/openstor`.

```sh
docker pull ghcr.io/openstor/openstor:latest
```

To use a host data directory:

```sh
docker run --rm \
  -p 127.0.0.1:9000:9000 \
  -e OPENSTOR_ROOT_USER -e OPENSTOR_ROOT_PASSWORD \
  -v /mnt/data:/data \
  ghcr.io/openstor/openstor:latest server /data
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

### Release artifacts and the Console pin

Before compiling, `buildscripts/build-release.py` verifies the pinned Console
archive SHA-256, every embedded static file, and the generated asset identity.
It downloads the durable pin URL by default; `--console-asset <path>` selects a
local archive for an offline or rehearsed build. A pin update requires the
OpenStor Console asset to exist at its durable release URL and pass this
non-mutating preflight first:

```sh
python3 buildscripts/fetch-console-asset.py --check --verify-extracted
```

`--check --verify-extracted` downloads (or, with `--asset <path>`, reads) the
pinned archive, validates its SHA-256 and required members, and confirms
without modifying any files that `internal/console/web/static/` and
`asset_identity.go` match that archive byte for byte.

The server draft contains the four binaries, final manifest, complete checksum
file, `LICENSE`, `NOTICE`, `CREDITS`, an `openstor-<TAG>-sbom.spdx.json` SBOM,
and an unsigned `openstor-<TAG>-provenance.json` in-toto/SLSA statement. The
build generates the SBOM for its binaries and direct source/dependency
identities and generates provenance for the built artifacts. The release
workflow publishes those files unchanged after the publisher rechecks their
checksums, source tag, GHCR digest, and immutable draft state. Container images
are GHCR-only; no Docker Hub or triple-application publication gate exists.

The Console repository owns the full frontend dependency SBOM. The server does
not synthesize that inventory; its fetcher requires the pinned archive to carry
`index.html`, `LICENSE`, `NOTICE`, `CREDITS`, `provenance.json`, `sbom.json`,
`THIRD_PARTY_NOTICES.txt`, and the bundled font licenses
`licenses/Archivo-OFL.txt`, `licenses/Geist-OFL.txt`, and
`licenses/Geist-Mono-OFL.txt`, and its manifest records both the upstream RustFS
baseline and the OpenStor Console repository/tag/commit.

## Configuration

### Management listener

The S3 listener bound to `--address` serves S3, STS, internode RPC, health and metrics. The optional native management listener is enabled with `--console-address` and serves `/openstor/admin/v3/...`, the embedded static Console at `/openstor/console/`, browser OIDC routes under `/openstor/console/api/oidc/*`, and the public `/openstor/console/runtime-config.json` bootstrap. When `--console-address` is omitted there is no management listener and no Admin API; Admin is never mounted on the S3 listener.

For plain-HTTP loopback access, bind both listeners to explicit loopback addresses:

```sh
openstor server --address "127.0.0.1:9000" --console-address "127.0.0.1:9001" /data
```

Browser access uses the embedded Console. Configure `OPENSTOR_CONSOLE_PUBLIC_URL` and `OPENSTOR_CONSOLE_S3_PUBLIC_URL` to the exact browser origins used to reach the management listener and the S3/STS listener. On non-loopback deployments both must use HTTPS. On wildcard HTTP listeners (such as `--address ":9000" --console-address ":9001"`) the server fails closed unless both origins are explicitly configured to literal loopback HTTP URLs (for example `http://127.0.0.1:9001` and `http://127.0.0.1:9000`); omitting them does not fall back to loopback for non-loopback access.

### Dedicated TLS certificates for the management listener

The S3 listener and the management listener can use independent TLS keypairs.

- The S3 listener uses `--certs-dir`; the management listener uses `--console-certs-dir` when supplied, otherwise it reuses the S3 TLS keypair.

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

- [OpenStor CLI](https://github.com/openstor/openstor-cli)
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
- [Release verification](https://openstor.dev/topics/releasing/)


## Contributing

Issues and pull requests are welcome at <https://github.com/openstor/openstor>. Read [CONTRIBUTING.md](./CONTRIBUTING.md) before submitting changes.

## License and provenance

OpenStor is licensed under the [Apache License, Version 2.0](./LICENSE). Attribution and third-party notices are retained in [`NOTICE`](./NOTICE) and [`CREDITS`](./CREDITS). OpenStor is not affiliated with, endorsed by, or sponsored by any upstream project.
