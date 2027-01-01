# OpenStor Server release notes

This OpenStor Server release provides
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
- Admin APIs, the embedded static OpenStor Console (with no separate Console
  backend or service), and the canonical `openstor` server binary and GHCR image.
- The Console restores the Lifecycle clock icon in the sidebar, aligns the
  System Settings sections, keeps the current breadcrumb usable on narrow
  screens, and gives plain-text page titles the same primary heading as the
  dashboard lists. Object folders containing literal percent signs open
  correctly, and opening an object preview from a direct link no longer repeats
  metadata requests. Shared tables, dialogs, checkboxes, and the loading,
  error, and not-found states follow the same responsive and accessible
  behavior across pages.
- The management listener redirects `GET /` and `HEAD /` to
  `/openstor/console/`, matching the browser console entry point users expect.
- Dependency pins use the recorded OpenStor SDK and OpenStor Kits module
  pseudo-versions and tested commits; both libraries are internal and have no
  independent release tags or artifacts.

## Compatibility and upgrade

OpenStor Server is a greenfield project and does not import legacy MinIO or
OtterIO configuration, metadata formats, or wire compatibility layers. Use
`openstor-cli` for command-line workflows and the embedded
OpenStor Console static asset pinned and shipped with the server release.
Container images are published only as `ghcr.io/openstor/openstor:<tag>` under
immutable release tags, and registry aliases are promoted separately after
publication.

## Verification

Release candidates require successful main `go.yml`, `lint.yml`, and release
checks on the exact tagged commit (four-node S3 E2E runs on main/PR pushes, and
is not part of the release gate). The build verifies the
pinned Console archive, all embedded static bytes, and the generated asset
identity before compilation. A Console pin may be updated only after its durable
OpenStor Console release asset has been published and verified with
`python3 buildscripts/fetch-console-asset.py --check`.

The server build copies `LICENSE`, `NOTICE`, and `CREDITS`, generates an SPDX
SBOM for the release binaries and direct dependency identities, and writes an
unsigned in-toto/SLSA provenance statement. The final checksum covers every
binary, legal file, SBOM, provenance statement, and release manifest. The
Console repository owns the frontend dependency SBOM; the server does not
synthesize one, but requires the Console archive's `index.html`, `LICENSE`, `NOTICE`, `CREDITS`, `provenance.json`, `sbom.json`, `THIRD_PARTY_NOTICES.txt`, and the bundled font OFL files under `licenses/`.

Publication is server-only: the publisher validates the exact unchanged draft
inventory and checksums, complete SDK/kits and Console evidence, remote-tag
commit, and GHCR tag digest, then rechecks immutable state immediately before
publication. There is no server-and-CLI or triple-dashboard publication gate.
