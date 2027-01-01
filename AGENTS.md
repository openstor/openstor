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


## 11. Mandatory pre-commit, pre-push and release CI checklist

Every contributor and agent must run and record this checklist before `git commit`, before `git push`, and again before creating any `RELEASE.*` tag or dispatching a release workflow. A check that was not executed is `not verified`, never "passed". These rules come from CI failures that actually occurred in this repository and its sibling repositories.

### 11.1 CI failures already observed (never repeat them)

1. **Lint failed on push even though `go vet` and `go test` passed.** `lint.yml` runs `golangci-lint` `v2.15.0` with `--config ./.golangci.yml --timeout 10m --build-tags kqueue` and `only-new-issues: true`. On `push` it passes `--new-from-patch=<push.patch> --new=false`, so legacy issues outside the diff do not fail CI, but every new or modified line must be clean. Observed failure classes:
   - `revive`: exported comments not directly above the declaration, or comment text not starting with the exact symbol name (`revive` does not understand Markdown block comments inside `var (...)` groups — a comment on one entry inside `var (...)` fails with "should be of the form ..." or misplaced-comment; document a `var (...)` or `const (...)` group with one comment directly above `var (`/`const (` or comment every exported entry immediately above it).
   - `revive` `receiver-naming`: receiver names must be consistent across all methods of a type (`s3` on `*Handler` in `internal/s3api`, `r` on `*Config` in `openid`).
   - `revive` `unused-parameter`: rename unused parameters to `_` (or remove the parameter and update all callers/tests).
   - `unused`: dead helpers, methods, types, or constants left behind after a refactor. Delete dead code instead of leaving orphans.
   - `ineffassign`: a variable assigned and overwritten before ever being read. Remove the dead assignment.
   - `misspell` (US locale): write `canceled` (one `l`), including inside comments.
   - `gofmt`/`goimports`: formatting and import grouping (including generated Go files such as `asset_identity.go` — fix the generator's formatting output, never hand-format only the output).
   - **Typecheck masking other linters:** when `typecheck` fails, golangci-lint can report `typecheck` issues while hiding `unused`/`revive`/`ineffassign` findings. Fix type errors first, then re-run the full linter until `0 issues.`
   - **Broken local golangci-lint binary:** a golangci-lint binary built with an older Go toolchain than `go.mod` refuses to run (`can't load config: the Go language version ... is lower than the targeted Go version`). Build a matching `v2.15.0` binary with Go >= the `go.mod` version into a temp `GOBIN` outside the repository:
     `GOWORK=off GOBIN="$(mktemp -d)" go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.15.0`
2. **Four-node S3 E2E timed out because Admin clients pointed at the S3 listener.** After listener separation, `test/e2e/driver` built its admin SDK client against the S3 port and harnesses omitted `--console-address`; nodes logged `All OpenStor sub-systems initialized` and reported `4 Online`, yet `ServerInfo` admin calls timed out for 120s because Admin lives only on the management listener. Never treat S3 `/openstor/health/ready` readiness or "4 Online" logs as proof Admin works. The S3 listener serves only S3, STS, health, metrics, and internode RPC; Admin (`/openstor/admin/v3/*`), embedded Console, OIDC browser routes, and `/openstor/console/runtime-config.json` are served only by `--console-address` (and never `/crossdomain.xml` or single-port Admin fallback). E2E harnesses must start servers with `--console-address` (and `--console-certs-dir` for TLS management) and direct `admin.New*` and admin URLs to the management endpoint via `E2E_ADMIN_ENDPOINT` (plus per-endpoint `E2E_ADMIN_SOURCE_ENDPOINT` / `E2E_ADMIN_TARGET_ENDPOINT` for replication/pool e2e) while keeping S3 SDK and raw S3 requests on the S3 listener. Reproduce CI harness runs with the harness's real topology and environment: readiness asserts exact topology (`uniqueOnlineDisks == 4`, `Servers == 4`), `driver run` requires HTTPS (SSE-C) and Webhook target configuration (`OPENSTOR_NOTIFY_WEBHOOK_*`).
3. **Skipped local Python tests hid real CI tests.** Binary-dependent tests in `buildscripts` skip silently when `OPENSTOR_TEST_BINARY` is unset; seeing `OK (skipped=2)` locally is not evidence. Always build the server binary to a temp path outside the repository and run the Python suite with `OPENSTOR_TEST_BINARY` set and **0 skipped**.
4. **Untracked files made local runs pass while clean CI checkout failed.** CI checks out the committed git tree, not your working tree. Source files, tests, `internal/console/web/static` extracted assets, generated `asset_identity.go`, `console-asset.json`, scripts, and test fixtures that exist only as untracked files on your machine do not exist in CI. Stage and commit every required file.
5. **Nonexistent `TMPDIR` and NVMe `TMPDIR` broke tests.** Pointing `TMPDIR` at a directory that does not exist caused `tempfile` `FileNotFoundError` and Go `creating work dir` failures. Always `mkdir -p` a custom `TMPDIR` before exporting it, and leave `TMPDIR` at default `/tmp` when running `./pkg/disk` (`TestFree` fails with `Unexpected FSType UNKNOWN` on non-rootfs filesystems).
6. **Mechanical edits broke identifiers or formatting silently.** Blind substring replacement (`c.` -> `r.`) corrupted `DiscoveryDoc.` into `DiscoveryDor.` once. Never trust scripted text edits without immediately running `gofmt`/compile/vet/lint. Never call `os.Exit` in Go test helper processes before cleanup (`defer kill` does not run on `os.Exit`); kill child processes with signals and block in `cmd.Wait()` (or `syscall.Kill(-pgid, ...)`) inside `finally`/`t.Cleanup` so test binaries never orphan.

7. **Server node SIGSEGV during startup crashed `migrator` Real-source E2E on an unrelated docs push (run `53087854211`).** Node 3 panicked in `(*BucketVersioningSys).Enabled` (`internal/bucket/versioning.go`) via `cmdXLConfig` `BucketVersioned` during `newAllSubsystems` -> `newBucketSys()` -> `newReplicationStats` -> `LoadDataUsageFromBackend` reading a pre-existing `.openstor.sys/buckets/.usage.json`. In `newAllSubsystems` all 14 bucket subsystem fields (`rt.bucket`, `rt.bucketMetadataSys`, `rt.bucketVersioningSys`, etc.) and `rt.s3` are assigned only after `newBucketSys()` returns (and `rt.s3` only at `initS3Handler`), while `GetObjectNInfo` also calls `NewGetObjectReader` after `objectInfo`. Fresh clusters never had `.usage.json` so `getObjectFileInfo` returned not-found before `objectInfo`; persisted clusters hit it immediately. Rules: every closure in `cmdXLConfig`/`cmdXLDeps`/`fileInfoToObjectInfo` that touches a subsystem field assigned after `newBucketSys()` or `initS3Handler()` must nil-guard that field (or use `rt.protocolHandler()` for `NewGetObjectReader`/`NewGetObjectReaderFromReader`, which already falls back safely) and return a safe zero value / `types.ErrServerNotInitialized` / `false` while uninitialized — never assume readiness because a process HTTP endpoint is up. Run `go test -count=1 -run 'TestNewBucketSysWithExistingUsageCacheBeforeSubsystemsAssigned|TestStorageCallbacksSafeBeforeSubsystemsAssigned' ./internal/server` and real multi-restart E2E before pushing changes to `internal/server` init order or `xl` callbacks.

### 11.2 Mandatory pre-commit and pre-push commands

Run from the repository root with `GOWORK=off` (and clean up temp binaries/dirs afterward):

```sh
# 1. Format and vet
test -z "$(gofmt -l $(git ls-files '*.go'))" || { gofmt -l $(git ls-files '*.go'); false; }
go vet ./...

# 2. golangci-lint (v2.15.0 built with Go >= go.mod version; binary in /tmp outside repo)
# CI uses --new-from-patch + only-new-issues; bare whole-tree lint also flags legacy lines outside diff.
# Stage intended changes first (git add intended files), then lint the diff against HEAD (or origin/main before push):
PATCH_FILE="$(mktemp)"
git diff HEAD -- '*.go' > "$PATCH_FILE"
golangci-lint run --new-from-patch="$PATCH_FILE" --new=false --config ./.golangci.yml --timeout 10m --build-tags kqueue
rm -f "$PATCH_FILE"

# 3. Python buildscripts tests with real server binary: require OK and skipped=0
PYBIN_DIR="$(mktemp -d)"
CGO_ENABLED=0 go build -o "$PYBIN_DIR/openstor" .
PYTHONDONTWRITEBYTECODE=1 OPENSTOR_TEST_BINARY="$PYBIN_DIR/openstor" python3 -B -m unittest discover -s buildscripts -p 'test_*.py'
rm -rf "$PYBIN_DIR"

# 4. Go tests: touched packages on every commit; full non-pkg/disk suite before pushing risky/shared changes
go test -count=1 -run 'TestNewBucketSysWithExistingUsageCacheBeforeSubsystemsAssigned|TestStorageCallbacksSafeBeforeSubsystemsAssigned' ./internal/server
go test -count=1 ./internal/adminapi ./internal/iam ./internal/server ./internal/config/identity/openid ./internal/s3api
go test -p 1 -count=1 $(go list ./... | grep -v '/pkg/disk$')
go test ./pkg/disk   # default TMPDIR (/tmp)

# 5. Concurrency-sensitive packages race check for IAM/OIDC/session/revocation changes
go test -race -count=1 ./internal/iam ./internal/config/identity/openid ./internal/adminapi ./internal/server

# 6. E2E driver tests and unit checks when test/e2e changes
(cd test/e2e/driver && GOWORK=off go test ./...)

# 7. Embedded Console asset pin check (required before any server release push)
python3 buildscripts/fetch-console-asset.py --check --verify-extracted
# (On a fresh clone without extracted internal/console/web/static files, run without --check once first:
#  python3 buildscripts/fetch-console-asset.py   # downloads pinned zip and extracts static assets)
```

Before committing and after running tests, verify `git status --porcelain` contains only intended files. Remove temporary server binaries (`./openstor`, `/tmp` smoke dirs) and untracked `.pyc` files (only untracked ones from `git ls-files --others`, never delete or `git checkout` tracked files). Use `PYTHONDONTWRITEBYTECODE=1` and `python3 -B`. Preserve LICENSE/NOTICE/attribution; never hand-edit license text to satisfy `git diff --check` whitespace warnings (`--check` findings in untouched verbatim license text are reviewed and justified, code files must be clean).

When a change alters user-visible behavior, flags, headers, error codes, limits, or releases, update website EN and ZH pages together in the same change set (see section 1). After editing `AGENTS.md` itself, run repo tests as well.

### 11.3 Mandatory pre-release rules

- Required `push` CI on `main` at the exact `origin/main` commit must all be `completed` with `conclusion == success` and `event == push` before dispatching `prepare-release.yml`:
  - `.github/workflows/go.yml`
  - `.github/workflows/lint.yml`
  - `.github/workflows/release-checks.yml`
  Query via GitHub Actions API by workflow file with `?head_sha=<sha>&branch=main&event=push` (do not match display names such as `Push on main` that belong to other event types). `release.yml` also enforces these in `release-ci.py`.
- Tags are immutable `RELEASE.YYYY-MM-DDTHH-MM-SSZ` (UTC timestamp at release time). Never move, delete, or reuse a pushed tag, even if its workflow failed before producing a release. Fix on `main`, merge new commits, and generate a fresh tag with `buildscripts/prepare-release-tag.py` (it checks clean tree, `HEAD == origin/main`, unused tag, non-empty `RELEASE_NOTES.md`, and green required CI).
- Do not hand-create a tag via REST `POST git/refs` with a token and expect tag push events to fire — GitHub does not emit `push` workflows for token-created refs. Let `prepare-release-tag.py` create the tag ref and dispatch `release.yml` itself, and pass explicit `source_sha` where supported so the build binds to the exact commit.
- Publish strictly in order, watching each run to `completed`/`success` before starting the next:
  1. `prepare-release.yml` -> `release.yml` builds and verifies assets and creates a **draft** GitHub release plus immutable tag. It never publishes directly.
  2. `publish-release.yml` with input `tag` -> verifies remote assets, manifest pin bindings (`console_asset` from the tag commit's `console-asset.json` and `tested_dependencies` from tag commit's `go.mod`, strict SPDX/SLSA key sets and values), updates release title to `tag`, and publishes non-draft/non-prerelease.
  3. `promote-release.yml` with input `tag` -> promotes GHCR image to `:latest` and verifies digests. If `promote-release.yml` fails on a transient GitHub API HTTP 5xx after partial steps succeeded, inspect logs to confirm what completed and re-run only the idempotent promote workflow (`promote-release.yml`) — never re-run draft asset build over an existing release blindly.
- After promotion, verify online: GitHub release `name == tag`, `draft == false`, `prerelease == false`, `GET /repos/openstor/openstor/releases/latest` returns `tag_name == tag`, and GHCR `Docker-Content-Digest` for both `ghcr.io/openstor/openstor:<tag>` and `:latest` equals `release-manifest.json` `images[0].digest` (query `https://ghcr.io/v2/openstor/openstor/manifests/<ref>` with `Accept: application/vnd.oci.image.index.v1+json` and an anonymous pull bearer token; no docker daemon required).
- Token/API-created tags do not emit GitHub Actions tag-push events. `openstor` and `openstor-cli` `prepare-release-tag.py` explicitly dispatch `release.yml` after creating the tag ref, whereas `migrator` `release.yml` relies on a real `git push` tag event — always follow each repository's own tag procedure in its `AGENTS.md`.
- Agent runner hygiene: background processes started with `start_new_session=True` or `setsid` survive parent shell exit. Record runner PIDs (pidfile/pidfd) and never start a second concurrent runner writing the same run directory (use `flock` in shared orchestrators). Monitoring scripts must exit non-zero on an empty run-ID list (never treat zero matched runs as "all passed") and must not let `grep` pipelines with zero matches abort under `pipefail` without printing run status diagnostics.
