# OpenStor Server Engineering Guide

This file governs `openstor/openstor`. It is a durable engineering guide for future contributors, not temporary commentary for one pull request.

## 1. Language and documentation

English is the canonical language for this repository.

- Use English for AGENTS files, architecture, design documents, implementation plans, code comments, identifiers, test names, commit messages, review discussions, and normative documentation.
- Localized reading material such as `README_zh_CN.md` is allowed, but it must not become the source of architectural or engineering rules.
- Preserve historical documents in their original language. New and rewritten normative content must be English.

### Documentation ownership

User-facing documentation for every OpenStor project — user guides, deployment and migration guides, release procedures, and acknowledgments — lives in the sibling `openstor/website` repository (`content/topics/`), built into openstor.dev. This repository keeps root policy files (`README.md`, `AGENTS.md`, `SECURITY.md`, `CONTRIBUTING.md`, `RELEASE_NOTES.md`, `ACKNOWLEDGMENTS.md`), licenses, provenance, and code-coupled specifications and implementation plans under `docs/specs/` and `docs/plans/`.

When a change alters user-visible behavior, configuration, compatibility, limits, release procedure, or design, update the matching page in the website repository together with the code. During development all project repositories are checked out together, so the website documentation directory is available next to this repository.

### Cross-repository impact analysis

Before adding, changing, or removing a feature, perform an explicit impact analysis for every affected project and artifact, not only the file being edited. At minimum inspect:

- `openstor/openstor`: S3 and Admin protocols, IAM/STS, storage and metadata formats, FS/Erasure/Server Pool behavior, replication/ILM, healing, notifications, local encryption, startup, and release assets.
- `openstor/openstor-cli`: commands, help, data operations, Admin/IAM/Replication/ILM flows, capability discovery, and CLI release assets. The browser management UI is not part of this repository.
- `openstor/console`: the pure Next.js/React static Console frontend derived from RustFS Console v0.1.52, branded OpenStor and built as a pinned `openstor-console-<tag>.zip` static asset embedded into the OpenStor server binary. It has no Go backend, runtime service, service image, deployment controller, independent release train, generic S3 proxy, in-process dispatch or second session implementation. The active branch contains only frontend source, build configuration, frontend tests, static-asset release files and license/provenance files.
- `openstor/openstor-sdk`: an internal library consumed only by OpenStor application repositories (`openstor`, `openstor-cli`, and migrator E2E). It has public client APIs, request/response models, signing and streaming behavior, checksum and upload limits, replication metadata transport, examples, tests, and module version consumers. It has no independent release flow, release tags, release artifacts, release images, or release notes; CI on `main` is its quality gate. Applications pin it by Go commit pseudo-version in `go.mod`; the `/v8` module path remains and breaking changes follow Go module path rules.
- `openstor/openstor-kits`: an internal library with one root module containing checksum/crypto primitives, supported architectures, cgo/assembly behavior, and licenses. It has no independent release flow, release tags, release artifacts, release images, or release notes; CI on `main` is its quality gate. Applications pin it by Go commit pseudo-version in `go.mod`.
- `openstor/migrator`: source and target metadata schemas, semantic conversion and validation, fail-closed handling of new fields, transaction/recovery behavior, and real-source E2E. Do not assume an unknown metadata key can be copied or ignored safely. It pins the SDK and kits libraries by Go commit pseudo-version and records the tested commits in its release manifest/evidence.
- `openstor/website`: user guides, compatibility/limits documentation, deployment/migration guidance, navigation, examples, and generated documentation links.
- `openstor/charts`: values, topology/storage limits, secrets, upgrade behavior, documentation, and chart tests when the change affects deployment.

For each item, record whether it is **unchanged with evidence, modified with tests, or deliberately out of scope with a reason**. Check both directions of every protocol and dependency: producers and consumers, source and destination, client and server, source and target migration, and direct and transitive module users. Preserve existing consumers and public contracts unless a coordinated, fully tested change is explicitly approved. Do not declare the server work complete while an affected client, UI, migration path, or documentation site silently retains incompatible behavior.

Every new or changed S3/Admin/Console-visible feature must include focused unit/integration tests and real E2E coverage, including negative and failure paths, proportional to its risk. User-visible compatibility, limits, headers, and restrictions must be documented in the website repository in the same change. A test not actually run is reported as "not verified", never as "passed".

## 2. Project nature and product boundary

OpenStor is a **greenfield** object storage project. It borrows code from OtterIO/MinIO and related projects, but it is not a compatible distribution and does not inherit their runtime behavior, configuration, data formats, Admin protocols, or client behavior.

### Retained

- Standard `openstor server`, FS, Erasure, static-endpoint Distributed Erasure, and multiple Server Pools
- Standard S3 API, AWS SigV4, versioning, Object Lock, basic lifecycle, and RestoreObject
- Admin, native IAM, service accounts, OIDC, and the embedded browser Console
- Replication and ILM remote tier, including their legitimate shared remote-target abstractions
- Persistent bucket notifications with Webhook as the only target type, plus the ephemeral `listen-notification` stream (including `BucketCreated:*`/`BucketRemoved:*`) as an OpenStor extension
- Local master keys, SSE-S3, SSE-C, and local encryption
- `ObjectLayer` and other storage abstractions that have a concrete current purpose
- rclone, the OpenStor SDK, and the OpenStor CLI data plane

### Excluded

- NAS/S3 Gateway, S3 Select, LDAP, external KMS (Vault/KES), SSE-KMS (`aws:kms` and KMS variants), external OPA, SigV2 authentication, etcd/CoreDNS/federation, RDMA, and Disk Cache
- Elasticsearch/MySQL/PostgreSQL/Redis notification drivers and the active `simdjson-go` module
- Deprecated features, compatibility aliases, legacy configuration import, dual implementations, and staged deprecation

## 3. Architectural simplicity is mandatory

1. **Architectural simplicity takes precedence over clever implementations, borrowed structure, and superficial compatibility.**
2. Each capability has one authoritative implementation, one request path, and one source of truth.
3. Do not add wrappers, aliases, shims, fallbacks, feature flags, or temporary compatibility branches for old names or behavior.
4. Do not write deprecated features, migration periods, deprecation periods, or code that exists only to be cleaned up later.
5. Removal is complete only when implementation, configuration, dependencies, routes, UI, tests, documentation, build scripts, and release assets are all addressed.
6. Fail explicitly and safely. Never silently downgrade authentication, authorization, protocol security, or capability checks.
7. Do not introduce a framework, service, global state, or abstraction when a simpler structure solves the problem.

## 4. Removal and extraction rules

Before removing a file, package, function, type, constant, or configuration item:

1. Find every consumer through text search, Go package dependencies, go.mod, tests, and UI call paths.
2. Classify each item as **delete, move, rewrite, or retain**, with a short reason.
3. Move code that is still required into a semantically correct domain module before deleting its old home.
4. The extracted code must form a real domain abstraction. Do not dump it into `common`, `util`, `misc`, or another god object.
5. After removal, reject dangling imports, stale feature flags, placeholder implementations that only return "deprecated", and unused compatibility types.

Example: the borrowed server rejects `<Type>SELECT</Type>` restore with 501 before execution, and normal `<Days>` `RestoreObject` uses only the restore expiry days. Therefore SDK `SelectParameters`, `api-select.go`, and `restoreobject-select.go` are deleted, not extracted into a new file. Normal `<Days>` `RestoreObject` (`examples/s3/restoreobject.go`) remains. Reject `<Type>SELECT</Type>` with 501 and SELECT-only parameters explicitly so XML unknown-field ignoring cannot turn a SELECT request into `<Days>` restore.

`ObjectLayer` remains because FS and Erasure need it. Bucket targets remain only where Replication and ILM have a genuine shared meaning. Do not create a broad remote-service framework merely to avoid a few lines of duplication.

## 5. Canonical runtime identity

The only supported identities are:

- Module: `github.com/openstor/openstor`
- Binary: `openstor`
- Environment: `OPENSTOR_*`
- Routes: `/openstor/...`
- Extension headers: `X-OpenStor-*`
- ARN: `arn:openstor:`
- Metadata root: `.openstor.sys`

Do not implement or retain:

- `OTTERIO_*`, `OC_*`, `MC_*`
- `/otterio/...`, `X-Otterio-*`, `arn:otterio:`
- `.otterio.sys`
- `NewEnvOtterIO`, MinIO-specific providers, OC/MC configuration import, or legacy environment fallbacks
- Protocol auto-negotiation, cross-prefix replay, or legacy data migration
- Partial credentials downgraded to anonymous access: any partially populated credential pair returns an explicit error; anonymous credentials are allowed only when all credential variables are absent
- Server bootstrap reads only `OPENSTOR_ROOT_USER` and `OPENSTOR_ROOT_PASSWORD`. SDK client environment credentials support `OPENSTOR_ROOT_USER`/`OPENSTOR_ROOT_PASSWORD` first, then `OPENSTOR_ACCESS_KEY`/`OPENSTOR_SECRET_KEY` under the same partial-pair error rule.

AWS/S3 standard names, SigV4, `X-Amz-*`, and standard `arn:aws:*` are protocol identifiers, not legacy fork identities, and remain where required.

## 6. Code structure

- Organize packages by domain responsibility and avoid shared global state and dependency cycles.
- Give each file one clear responsibility. Names and comments describe current behavior.
- Write comments for future readers. Do not leave PR history, "recently removed", "formerly compatible", or migration narratives in source comments.
- Preserve original copyright and attribution. Describe modifications through current implementation documentation and provenance, not invented authors or legal entities.
- Do not abstract merely to remove duplication. Abstract only when the shared meaning is stable and at least two real consumers exist.

## 7. Console and management listener

The Console is a pure static frontend embedded in the OpenStor server; there is no separate browser service, image or deployment:

- The optional `--console-address` native `net/http` management listener serves `/openstor/admin/v3/*`, embedded Console assets under `/openstor/console/`, OIDC browser routes under `/openstor/console/api/oidc/*` and the public `GET /openstor/console/runtime-config.json` bootstrap. `--console-certs-dir` supplies its optional dedicated TLS keypair. Legacy admin listener flags, the Fiber Admin adapter and the single-port Admin fallback do not exist.
- The S3 listener (`--address`) serves S3, STS, internode RPC, health and metrics only. It never serves Admin, Console static assets, runtime-config, OIDC routes, management CORS or crossdomain policy for the management listener.
- Browser clients talk directly to real S3/STS and Admin APIs with short-lived STS credentials and SigV4. Root temporary credentials are memory-only; IAM/OIDC credentials use sessionStorage only. No SecretAccessKey or SessionToken is stored in localStorage/IndexedDB.
- Keep policy/versioning/lifecycle settings, native/OIDC account and IAM flows, standard S3 Object Lock (retention and legal hold), version history, and object/ZIP/sharing operations working. Removed features must not leave menus, buttons, forms, status text, hidden routes or API calls behind. Replication, ILM and OpenStor event hold management live in `openstor-cli` and Server Admin/S3 APIs, not Console pages. Per-bucket CORS configuration is unimplemented on the server (compatibility GET returns `NoSuchCORSConfiguration`) and has no Console editor.
- The Console uses `/openstor/admin/v3/*` and actual OpenStor capability responses. Native root/IAM/OIDC temporary credentials use the one versioned `UserIdentity` registry with `ParentKind`, `ParentEpoch`, `SessionGeneration` and `ProviderRevision`; revocation is exact and generation checked. OIDC includes Back-Channel Logout 1.0 with retained historical validation profiles.
- The Console build is released only as a pinned `openstor-console-<tag>.zip` with version/URL/SHA-256, verified and embedded at build time. There is no floating latest, Dashboard image or triple-dashboard publishing gate.

## 8. Dependencies, licensing, and history

- Direct OpenStor requirements, replacements, imports, CI `uses:`, builds, and release downloads must not point to the soulteary or minio organizations.
- `github.com/openstor/openstor-sdk/v8` and `github.com/openstor/openstor-kits` are internal libraries without independent release/tag flows, release artifacts, or release images; their `main` CI is the quality gate.
- Application repositories pin both libraries in `go.mod` with Go commit pseudo-versions generated by `go get <module>@<commit-sha>`. Never write a bare commit SHA or fabricate a pseudo-version. Keep the SDK `/v8` path; breaking major changes follow Go module path rules.
- At each application release, update the pins to the selected validated SDK and kits commits, run the application test suite, commit `go.mod` and `go.sum`, and record the tested SDK commit and kits commit in the release manifest/evidence.
- Go dependency checksums (`go.sum`) must be regenerated or verified against the public module proxy with `GOWORK=off` and a fresh empty `GOMODCACHE` before committing; never derive or hand-edit checksums from a warm local cache, workspace checkout, or another repository. Module proxies omit symlinks and other non-module files, so local cache archives can disagree with proxy output.
- Allowed third-party packages and their transitive dependencies remain unchanged. A transitive soulteary/minio module does not by itself violate this rule.
- Preserve Git history, branches, tags, LICENSE, NOTICE, CREDITS, copyright headers, authors, and provenance.
- Release identity uses immutable UTC timestamp tags (`RELEASE.YYYY-MM-DDTHH-MM-SSZ`) for tags, GitHub release titles, and release-note version references. The GitHub release title is exactly the tag. Do not label OpenStor server releases with SemVer or product versions such as `v1.0.0`; generate the tag at release time instead of asking for a version number.
- All container image references must include the explicit registry host: `ghcr.io/openstor/openstor:<tag>`. Never use hostless names such as `openstor/openstor:<tag>` (Docker treats them as Docker Hub) and never publish OpenStor images to Docker Hub; GHCR is the only container registry.
- Historical soulteary/minio names are attribution, not runtime dependencies.
- Release artifacts must include applicable licenses, NOTICE, CREDITS, SBOM, and provenance.

## 9. Verification and adversarial review

Every change requires evidence proportional to its risk:

- Unit tests, real S3/Admin/Console integration, applicable race/cgo tests, and native platform checks
- FS, Erasure, static Server Pool, Webhook, Replication/ILM, RestoreObject, and local SSE regressions
- Negative tests proving removed routes, commands, providers, configuration, and UI entries are absent or explicitly rejected
- Release verification proving `go.mod` and `go.sum` pin both internal libraries and that release manifests/evidence record the tested SDK and kits commits
- Permission denials, conflicts, timeouts, cancellation, restarts, partial completion, and fail-closed behavior
- Do not use legacy repository downloads or legacy data migration as acceptance prerequisites for the greenfield project

High-risk changes require adversarial review for:

- **Correctness:** consumers, protocols, data, and failure paths
- **Security:** IAM, signatures, identities, sessions, keys, and write authorization
- **Simplification:** whether code, branches, global state, and dependencies actually decrease
- **Test coverage:** missing negative, concurrency, platform, and end-to-end cases
- **Documentation and licensing:** current consistency and preserved attribution

If a test was not executed, report it as "not verified", never as "passed".

## 10. Definition of done

Report completion only when all of the following are true:

1. Product boundaries and naming match this guide, with no deprecated or compatibility implementation.
2. Removed functionality has no residual implementation, dependency, UI, configuration, documentation, or release references.
3. Shared code required by retained features has been extracted into the correct domain module and passes its consumers' tests.
4. Every claimed test has actually run and has recorded evidence; unexecuted scenarios are listed explicitly.
5. Architectural review confirms that the resulting structure is simpler, not merely smaller in file count.
