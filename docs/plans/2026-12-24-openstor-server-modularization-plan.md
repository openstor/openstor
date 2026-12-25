# OpenStor Server Modularization & `OSXL 1.0` Master Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan phase-by-phase and task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Transform `openstor/openstor` from a 400+ file `package cmd` monolith using legacy `XL2 1.2`/JSON `xl.meta` into a cleanly layered, zero-global-state modular Go server built on OpenStor's native `OSXL 1.0` indexed metadata format (`pkg/osxl`). A future standalone GNU AGPLv3 `openstor/migrator` has only a one-way public-format boundary here and requires its own specification.

**Architecture:** Bottom-up extraction across Phases 0–5: guardrails and complete ledgers -> `pkg/osxl` -> foundation/support relocation plus storage contracts/lock/xlmeta -> metacache and FS/XL engines -> IAM/bucket/notify -> S3/Admin adapters and `internal/server.App`. After Phase 5, **Phase 5.5** upgrades all Go modules and JS dependencies across the four Apache-2.0 repositories and replaces deprecated packages before the independently gated Phase 6. Dependencies follow the explicit allowed-edge DAG in the master spec, not numeric same-layer rules. Every server phase leaves the tree buildable, green, and protocol-compatible with `openstor-cli` and `openstor-console`; Phase 6 is not a Phase 5 or Phase 5.5 deliverable.

**Tech Stack:** Go 1.27.5, `github.com/cespare/xxhash/v2`, `github.com/tinylib/msgp/msgp`, `github.com/gofiber/fiber/v3`, Python 3 (boundary verification), existing OpenStor server/CLI/Console integration suites.

**Master Spec:** `docs/specs/2026-12-24-openstor-server-modularization-spec.md`  
**Phase 1 Format Spec:** `docs/specs/2026-12-24-openstor-xl-meta-indexed.md`

## Global Constraints

- Execute Phases 0–5 only in `openstor/openstor` on branch `greenfield` (or dedicated phase branches merged locally into `greenfield`). Phase 5.5 executes across the four Apache-2.0 worktrees (`openstor`, `openstor-cli`, `openstor-sdk`, `openstor-kits`) on their existing branches; do not push, tag, publish, or create remote repositories/PRs without explicit human approval.
- Execute any future Phase 6 **only** under a dedicated specification in a separately approved `openstor/migrator` repository licensed under **GNU AGPLv3**. Never import, link, bundle, invoke, or copy migrator/AGPLv3 code into `openstor/openstor`. The import direction is an engineering boundary, not a legal-compatibility conclusion.
- Enforce `AGENTS.md`: English-only normative code/comments/tests/docs, canonical OpenStor identities (`OPENSTOR_*`, `/openstor/...`, `X-OpenStor-*`, `arn:openstor:`, `.openstor.sys`), zero compatibility shims/deprecated wrappers, zero legacy `xl.meta` support in `openstor/openstor`.
- Add **zero** new external dependencies to `openstor/openstor/go.mod` during Phases 0–5. Phase 5.5 is the authorized dependency refresh phase: it upgrades existing dependencies to latest stable maintained releases, replaces obsolete packages with maintained canonical alternatives or standard-library equivalents, and must not introduce unnecessary dependencies or excluded features.
- Run `GOWORK=off` for all Go commands, `gofmt` on all changed Go files, and commit after each completed task.
- Never claim an unexecuted test or platform passed; record unverified items explicitly in `the project implementation ledger`.

## Phase Exit Criteria (Mandatory Gate Between Phases)

Before starting Phase `N+1`, Phase `N` must pass ALL of:
1. `python3 buildscripts/check_package_boundaries.py` (DAG + forbidden-import + zero-global rules).
2. `GOWORK=off go build ./...` and `GOWORK=off go vet ./...` (excluding pre-existing upstream `pkg/argon2` assembly warnings if unchanged).
3. `GOWORK=off go test -short ./...` and **unfiltered** `GOWORK=off go test -race <every created or touched package> -count=1`; no `-run` subset may replace a required package race run. Phase 5 runs `GOWORK=off go test -race ./... -count=1`, including `cmd`.
4. `gofmt -l` empty, `git diff --check` clean, `go.mod` / `go.sum` free of unintended deps or `replace`.
5. For Phases 1, 3, 4, and 5: live S3/Admin/Console smoke verification against the built `openstor` binary using `openstor-cli` and `openstor-console`.
6. For every phase: run the cross-repo CLI contract gate against the exact candidate server checkout using a disposable CLI worktree or temporary modfile replacement. Assert the 11 direct public `pkg/*` imports and zero direct `cmd/*` imports, inspect transitive dependencies, then run `GOWORK=off go build ./...` and `GOWORK=off go test ./...` in the CLI. The gate must run and pass in at least one recorded environment; a missing sibling checkout cannot be reported as a pass or skipped as merely not verified.

---

## Phase 0: Baseline, Complete Disposition Ledgers & Automated Boundary Gate

**Objective:** Establish a measurable baseline, assign every file/symbol/state owner, and enforce the explicit allowed-edge DAG before moving code.

### Task 0.1: Build the architecture ledger and public-contract manifest

**Files:**
- Create: `buildscripts/architecture-ledger.json` (every `cmd/*.go` file and referenced symbol: move/split/rewrite/delete target, external receiver methods, generated codecs, config/reload owner, bootstrap role).
- Create: `buildscripts/public-package-contract.json` (the 11 direct CLI server dependencies required now: `pkg/auth`, `pkg/certs`, `pkg/console`, `pkg/iam/policy`, `pkg/madmin`, `pkg/mimedb`, `pkg/safe`, `pkg/trace`, `pkg/trie`, `pkg/wildcard`, `pkg/words`; mark `pkg/osxl` as required from Phase 1 for the future migrator, not as a Phase 0 pre-existing package).
- Update: `IMPLEMENTATION-LEDGER.md` with baseline file/global counts and explicit unverified scenarios.

- [x] **Step 1:** Verify clean `greenfield` worktree and baseline `GOWORK=off go test -short ./...`.
- [x] **Step 2:** Inventory every `cmd/*.go` file, including `object-api-utils.go`, `object-api-common.go`, `api-datatypes.go`, `tree-walk.go`, `endpoint.go`, and routers. Record `Endpoint`/`PoolEndpoints` from `cmd/endpoint.go`, **every external receiver method** (the original 15 datatype methods plus reader methods, `TransitionedObject.valid`, and metacache methods on XL/REST/erasure receivers), generated codecs, mutable non-`global*` state, and runtime/reload ownership. Phase 0 cannot complete with an unassigned file, symbol, or method.
- [x] **Step 3:** Scan all CLI Go files (including tests) and record zero direct `cmd/*` imports plus the exact 11 `pkg/*` paths. Also run `GOWORK=off go list -deps ./...` in the CLI and record the transitive `pkg/madmin -> pkg/auth -> cmd/jwt` path; direct scanning alone is not a relocation-safety proof.

### Task 0.2: Install `buildscripts/check_package_boundaries.py`

**Files:**
- Create: `buildscripts/check_package_boundaries.py`
- Create: `buildscripts/checkmutablestate.go` (standard-library `go/parser`/`go/ast` helper for mutable package state and service-locator patterns)
- Create: `buildscripts/tests/test_check_package_boundaries.py`

**Interfaces:**
- Reads `go list -json -deps ./...` and the Phase 0 manifests with `GOWORK=off`; generates an exact project-import inventory for every package and subpackage.
- Maintains baseline, per-phase, and final-target allowed-edge manifests. Baseline mode is a ratchet: recorded violations such as `pkg/madmin -> pkg/auth -> cmd/jwt` may only decrease and any new edge fails. Per-phase manifests explicitly allow the temporary `cmd -> pkg/osxl` and `cmd -> internal/{support,storage,metacache,control-plane}` edges needed during migration; Phase 5 removes every exception. `pkg/osxl` rules activate in Phase 1.
- Enforces final edges including `rest -> xhttp -> config`, `logger -> config`, `config/notify -> logger`, logger audit/HTTP-target -> xhttp, `crypto -> storage/types`, `xlmeta -> {pkg/osxl,storage/types,xhttp}`, `metacache -> {xlmeta,logger}`, `fs -> pkg/madmin`, and `xl -> metacache`. Any other retained source edge must be explicitly added or refactored before its move. Checks transitive closure wherever `cmd` or higher internal dependencies are forbidden.
- Invokes the standard-library Go AST helper to reject unapproved mutable package-level `var` state, including non-`global*` declarations and service locators; reviewed generated/sentinel exceptions must be narrow and explicit.
- Protects the public package manifest and performs the mandatory candidate CLI dependency/build/test gate from the global exit criteria. After JWT relocation, no `cmd/*` package may remain transitively reachable; the approved `internal/jwt` foundation edge is recorded explicitly.

- [x] **Step 1:** Write failing checker tests for valid edges, direct and transitive upward imports, `fs`<->`xl`, `pkg/osxl -> internal`, `storage/types -> crypto`, `madmin -> auth -> cmd/jwt`, mutable non-`global*` vars, service locators, and public-package removal.
- [x] **Step 2:** Implement the checker and make its unit tests plus live baseline ratchet pass with no new violations. Prove the baseline `cmd/jwt` exception and transitional `cmd` edges are phase-scoped, then run the mandatory baseline CLI dependency/build/test gate. Commit: `chore: add explicit package DAG and contract verifier`.

---

## Phase 1: `pkg/osxl` (`OSXL 1.0` Indexed Metadata) & Legacy `xl.meta` Removal

**Objective:** Deliver OpenStor's native indexed `xl.meta` format (`OSXL 1.0`) as a zero-`cmd`-dependency Apache-2.0 leaf package `pkg/osxl`, delete all legacy `xl.meta` v1 (`XLV1`/`LegacyType`) and `XL2 1.0`–`1.2` code, and replace `cmd/xl-storage-format-v2.go` with a thin adapter.

*(Full wire-format details are normative in `docs/specs/2026-12-24-openstor-xl-meta-indexed.md`.)*

### Task 1.1: Extract retained erasure/part types and delete legacy `xl.meta` v1 (`XLV1` / `LegacyType`)

**Files:**
- Create: `cmd/storage-erasure-types.go` (+ generated `cmd/storage-erasure-types_gen.go`)
- Delete: `cmd/xl-storage-format-v1.go`, `cmd/xl-storage-format-v1_gen.go`, `cmd/xl-storage-format-v1_gen_test.go`, `cmd/xl-storage-format_test.go`, `cmd/testdata/xl.meta`
- Modify: `cmd/storage-datatypes.go` (remove `FileInfo.XLV1`) + regenerate `_gen.go`
- Modify: `cmd/object-api-datatypes.go` (remove `ObjectInfo.Legacy`)
- Modify: `cmd/object-handlers.go`, `cmd/erasure-metadata.go`, `cmd/erasure-healing.go`, `cmd/erasure-sets.go`, `cmd/erasure-server-pool.go` (remove `XLV1`/`Legacy` branches)
- Modify: `cmd/xl-storage-format-utils.go` (remove JSON `xlMetaV1Object` fallback and unused `jsoniter` import)
- Modify: `cmd/xl-storage.go` (remove `xlMetaV1Object`/`AddLegacy`/`legacyDataDir` branches in `RenameData`)
- Modify: `cmd/xl-storage-format-v2.go` (remove `LegacyType`, `ObjectV1`, `AddLegacy`) + regenerate `_gen.go`
- Modify: `cmd/transition-storage_test.go`, `cmd/xl-storage_test.go`, `cmd/storage-datatypes_test.go`, `cmd/xl-storage-format-v2_test.go`

- [x] **Step 1:** Run `rg -n 'xlMetaV1|LegacyType|ObjectV1|AddLegacy|legacyDataDir|\.XLV1\b|\.Legacy\b|xlStorageFormatFileV1|xlMetaFormat|xlMetaVersion10|testdata/xl\.meta' cmd` to confirm complete consumer list.
- [x] **Step 2:** Move `StatInfo`, `ErasureInfo`, `BitrotAlgorithm`, `DefaultBitrotAlgorithm`, `ObjectPartInfo`, and `ChecksumInfo` into `cmd/storage-erasure-types.go` and generate `cmd/storage-erasure-types_gen.go`.
- [x] **Step 3:** Delete legacy v1 files and remove all `XLV1`/`Legacy`/`LegacyType`/`legacyDataDir` branches and tests; regenerate `cmd/storage-datatypes_gen.go` and `cmd/xl-storage-format-v2_gen.go`.
- [x] **Step 4:** Verify `GOWORK=off go build ./...` and `GOWORK=off go test ./cmd -run '^(TestXLV2|TestXLStorage|TestErasure|TestTransition)' -count=1` pass; commit.

### Task 1.2: Implement leaf package `pkg/osxl` (`OSXL 1.0`)

**Files:**
- Create: `pkg/osxl/types.go` (`VersionType` `{ObjectType=1, DeleteType=2}`, `ErasureAlgo`, `ChecksumAlgo`, `Object`, `DeleteMarker`, `Version`, `Version.Validate`, `Flags`, `Header`, `Entry`, `Meta`; no `omitempty` on `PartActualSizes`)
- Create: `pkg/osxl/types_gen.go` (generated by `msgp` for `Object`, `DeleteMarker`, `Version`; `//msgp:ignore Meta`)
- Create: `pkg/osxl/format.go` (`OSXL` magic/version, 34-byte headers, `Load`, `AppendTo`, `DecodeEntry`, `EncodeVersion`, `IsFormat`, O(1) structural `TrimData`)
- Create: `pkg/osxl/signature.go` (error-returning `Signature`/`BuildHeader`, `CompareHeaders`, `SortEntries`; per-disk fields excluded)
- Create: `pkg/osxl/inline.go` (presence-aware `Find`, fail-closed `Validate`, `List`, `Entries`, `Replace`, `Rename`, `Remove`; no `Repair`)
- Create: `pkg/osxl/format_test.go`, `pkg/osxl/signature_test.go`, `pkg/osxl/inline_test.go`

- [x] **Step 1:** Write failing tests exactly as in the detailed Phase 1 plan: canonical order/unique IDs on `Load`, receiver unchanged on errors, invalid models and parallel arrays, `PartActualSizes` presence, full header/payload/signature binding, checked lengths/non-aliasing `AppendTo`, public format vectors, and structural-only O(1) `TrimData` with `MaxUint32-16` arithmetic boundaries. Inline cases include duplicate/orphan/non-canonical keys, trailing bytes, present-empty versus absent, zero-byte `null`, exact flag/map agreement, and no DataDir fallback or repair. Tiny buffers declaring `0xffffffff` for every payload array/map and inline map must fail before allocation without panic/OOM.
- [x] **Step 2:** Implement bounded streaming/pre-scan/custom decoding for every nested collection before allocation, then `Version.Validate`, `DecodeEntry`, error-returning `Signature`/`BuildHeader(v, inline)`, and atomic mutation support. `DecodeEntry` checks exact consumption before model validation and full header equality. `Load` remains shallow and never sorts, repairs, or eagerly decodes historical payloads. Ensure imports remain limited to stdlib, `xxhash`, and `msgp`.
- [x] **Step 3:** Run `GOWORK=off go test -race ./pkg/osxl -count=1` and `python3 buildscripts/check_package_boundaries.py`; commit.

### Task 1.3: Replace `cmd/xl-storage-format-v2.go` with thin `pkg/osxl` adapter and update call sites

**Files:**
- Modify: `cmd/xl-storage-format-v2.go` (thin `xlMetaV2` wrapping `osxl.Meta`; remove `XL2 ` codec, `Versions` slice, inline data monolith, and generated `_gen.go` for `xl-storage-format-v2`)
- Delete: `cmd/xl-storage-format-v2_gen.go`, `cmd/xl-storage-format-v2_gen_test.go` (moved into `pkg/osxl/types_gen.go`)
- Modify: `cmd/xl-storage-format-utils.go`, `cmd/xl-storage.go`, `cmd/metacache-entries.go`, `cmd/metacache-walk.go`
- Modify: `cmd/storage-interface.go`, `cmd/storage-rest-{client,server,common}.go`, `cmd/xl-storage-disk-id-check.go`, `cmd/erasure-healing.go` for an explicit healing-only `RepairMetadata` operation and authenticated REST transport; update every StorageAPI wrapper/mock.
- Modify: `cmd/erasure-object.go`, `cmd/transition-restore-parts.go`; audit all restore-header remove/clear callers.
- Create: `cmd/xl-meta-adapter_test.go`, `cmd/xl-meta-storage_test.go`

- [x] **Step 1:** Rewrite the adapter using `DecodeEntry`: latest/versioned reads decode only requested entries and return `errFileCorrupt` for invalid decoded entries; empty `ListVersions` is safe. `AddVersion`, `UpdateObjectVersion`, and `DeleteVersion` atomically stage payload + inline map + header + signature + flags, preserve untouched payloads, and commit only after validation/sort succeeds.
- [x] **Step 2:** Derive flags centrally with `BuildHeader(v, inline)` using `v.Type == osxl.ObjectType && !inline && !(TransitionComplete && !activeRestore)`, where active restore is final `AmzRestore` presence. Only validated restore-expiry/replacement stages may clear that header; remove the unconditional `erasureObjects.PutObjectMetadata` clear and audit every remove/clear caller. Decisions use final merged/stored metadata, not a partial update map. Move transition inline removal inside `DeleteVersion` before header reconstruction, remove DataDir fallback and `TotalSize`, replace fail-open string UUID counting with typed/error-propagating input, initialize metadata maps, and preserve unencrypted length/MD5 filtering. Physical deletion remains after durable metadata commit.
- [x] **Step 3:** Make ordinary `WriteMetadata` create only on `errFileNotFound`; existing empty/corrupt/non-OSXL input returns `errFileCorrupt`. `UpdateMetadata` and `RenameData` reject existing invalid metadata while retaining valid-absence behavior; ordinary delete never recursively removes an object on invalid metadata. Add `RepairMetadata` solely for the quorum-validated healing call, including authenticated storage REST, and prove ordinary copy/multipart/write/delete cannot invoke it.
- [x] **Step 4:** Add the detailed plan's adapter/storage/metacache tests. Cover ongoing/unexpired/expired restore and replacement through `PutObjectMetadata` and `DeleteObject`; inline presence/transition cleanup/shared data dirs/nil maps/security filtering; and a corruption matrix for `ReadVersion`, `WriteMetadata`, `UpdateMetadata`, `RenameData`, and `DeleteVersion` covering valid absence, empty, bad magic, bad checksum, and invalid payload with exact byte/tree preservation. Prove only authenticated quorum healing can repair. Run unfiltered `GOWORK=off go test -race ./pkg/osxl ./cmd -count=1`, all other Phase 1 gates, live CLI/Console smoke, and update `IMPLEMENTATION-LEDGER.md`; commit.

---

## Phase 2: Foundation/Support Relocation & Complete Storage Contracts

**Objective:** Move support dependencies before their consumers, then extract backend-neutral locking, complete storage contracts, and the shared OSXL adapter without upward or crypto/control-plane dependencies.

### Task 2.1: Relocate `jwt`, config, HTTP, REST, logging, and crypto first

**Files:**
- Move: `cmd/jwt/**` -> `internal/jwt/**`
- Move: `cmd/config/**` -> `internal/config/**`; `cmd/logger/**` -> `internal/logger/**`; `cmd/http/**` -> `internal/xhttp/**`; `cmd/rest/**` -> `internal/rest/**`; `cmd/crypto/**` -> `internal/crypto/**`
- Modify: `pkg/auth` and all import callers. ObjectInfo encryption/range helpers remain in `cmd/` until the atomic types/xlmeta extraction in Task 2.2.

- [x] **Step 1:** Relocate JWT primitives first and encapsulate/eliminate mutable package pools/registries. Update `pkg/auth`; prove `GOWORK=off go list -deps ./pkg/auth ./pkg/madmin` contains no `cmd/*`. The allowed closure is `storage/types -> pkg/madmin -> pkg/auth -> internal/jwt`, with no higher internal dependency. Record the approved transitive `internal/jwt` edge in the public-contract manifest and run the candidate CLI gate. Do not add a blanket madmin exception if this fails.
- [x] **Step 2:** Relocate the other five support trees with edges `logger -> config`, `xhttp -> config`, `rest -> {xhttp,logger}`, and base `crypto -> {xhttp,logger}`. Also declare `config/notify -> logger`, logger audit/HTTP-target -> xhttp, `metacache -> logger`, and `fs -> pkg/madmin` in the applicable manifests or remove those call edges explicitly. Do not convert ObjectInfo methods yet.
- [x] **Step 3:** Replace support singleton services with instance ownership before gating the move: logger target/audit registries, deployment/log-once state, REST error metrics, storage-class `ConfigLock`, and dial-context function variables become `App`/support-runtime, client/registry, snapshot-store, or dialer-instance fields. No broad mutable-state exceptions are allowed. Run the live AST check on every moved package, unfiltered race tests on every moved package and `./cmd`, full build, and the candidate CLI gate; commit.

### Task 2.2: Atomically extract backend-neutral lock, `internal/storage/types`, and `internal/storage/xlmeta`

**Files:**
- Create: `internal/storage/lock` from `cmd/namespace-lock.go` (`RWLocker`, exported dynamic timeout abstraction, local namespace locking).
- Create: `internal/storage/types/{erasure,fileinfo,object,storage,errors,config,httprange}.go` and regenerated `_gen.go` files.
- Move/split: `cmd/xl-storage-format-v2.go`, `cmd/xl-storage-format-utils.go`, and required conversion helpers -> `internal/storage/xlmeta`.
- Move from `cmd/endpoint.go`: endpoint-related types according to the Phase 0 ledger; correct the former `storage-interface.go` attribution.
- Modify: `internal/crypto` with free functions split from `cmd/encryption-v1.go` and `cmd/object-api-utils.go`.
- Delete/shrink all moved definitions in one green commit; no permanent alias or temporary cross-package method shim.

- [x] **Step 1:** Close the complete interface inventory: `RWLocker`, bloom filter, exported dynamic timeout, healing tracker, data-usage cache, `WalkDirOptions`, `BitrotVerifier`, `GetObjectReader`, `PutObjReader`, `ObjectToDelete`, `DeletedObject`, `HealObjectFn`, `HealthOptions`, `HealthResult`, `HTTPRangeSpec`, `TransitionedObject`, endpoint types, exported lock constants, and private `ObjectInfo` fields/accessors. Allow only standard `net/http`, approved `pkg/hash`, `pkg/madmin`, `pkg/bucket/replication`, and SDK `encrypt`/`tags` dependencies after Task 2.1's closure check.
- [x] **Step 2:** In the same compilable change, move `BitrotAlgorithm` methods and pure `ErasureInfo`/`FileInfo` methods with their types; move validation helpers or return typed errors while leaving logging at callers; regenerate all ten external generated `ErasureInfo`/`FileInfo` MessagePack methods. Move `GetObjectReader.Close/Read`, `PutObjReader.Size/MD5CurrentHexString`, and `TransitionedObject.valid` (exported as `Validate`) with their types. Convert `ObjectInfo.{DecryptedSize,GetDecryptedRange,EncryptedSize,GetActualETag,GetActualSize}` into `internal/crypto` free functions and move only pure compression predicates with `ObjectInfo`. Replace `PutObjReader.WithEncryption` with a crypto-neutral `WithEncryptedReader(encReader, sealMD5Fn)` operation and an `internal/crypto` helper supplying the key/seal callback; no storage-types -> crypto edge.
- [x] **Step 3:** Place the shared adapter below metacache and XL, importing only `pkg/osxl`, storage types, `internal/xhttp`, and public lifecycle leaves. Convert `FileInfo.ToObjectInfo` in that same change into an `xlmeta` converter with explicit versioning/default-storage-class configuration and local transition/restore parsing. Do not move `globalBucketVersioningSys`, `globalOpenStorDefaultStorageClass`, or control-plane imports into storage types/xlmeta.
- [x] **Step 4:** Add standalone type/adapter/error/JSON tests plus MessagePack roundtrips. Preserve `msgp:tuple` directives and exact field order for `FileInfo`, `DiskInfo`, and `VolInfo`; capture lightweight pre-move bytes and prove post-move byte equality or old/new decode compatibility using the pinned generator. Rolling upgrades remain unsupported, but new-code roundtrips alone are not accepted as relocation evidence.
- [x] **Step 5:** Run unfiltered `GOWORK=off go test -race ./cmd ./internal/crypto ./internal/storage/... -count=1`, direct/transitive DAG checks, full build/tests, and commit the atomic extraction.

---

## Phase 3: Extract Storage Engines & Listing Cache (`internal/metacache`, `internal/storage/fs`, `internal/storage/xl`)

**Objective:** Move all ~76 storage/listing files out of `cmd/` into three explicitly isolated packages with zero global-state reads.

### Task 3.1: Extract engine-independent `internal/metacache` core

**Files:**
- Move & refactor only engine-independent metacache core/types/files -> `internal/metacache/*.go` (keep `_gen.go` regenerated there). Split methods whose receivers belong to `xlStorage`, `xlStorageDiskIDCheck`, storage REST client/server, `erasureObjects`, or `erasureServerPools` into the matching Task 3.3 sub-commits.
- Inject dependencies via `metacache.Config` / `metacache.Deps` (eliminating `globalDirSuffixWithSlash`, `globalNotificationSys`, `globalIsErasure`).
- Dependencies allowed: `internal/storage/types`, `internal/storage/xlmeta`, `internal/logger`, and only the public leaf utilities explicitly recorded in the Phase 0 ledger. OSXL decoding and `FileInfo` conversion come from `xlmeta`, never `cmd`.

- [x] **Step 1:** Audit all `cmd/` symbols referenced by `cmd/metacache*.go`; define `metacache.Config` and `metacache.Store` for persistence, and route `getFileInfo`/`getFileInfoVersions` through `internal/storage/xlmeta`.
- [x] **Step 2:** Move only engine-independent files to `internal/metacache/`, regenerate `msgp`, and wire callers. Do not create non-local receiver methods: `xlStorage`/disk-check `WalkDir` moves in 3.3a, erasure `listPath`/`streamMetadataParts` in 3.3b, and storage REST `WalkDir`/`WalkDirHandler` in 3.3c. Export or wrap the narrow metacache options/entry types those methods need. Preserve structural-only `TrimData` with semantic validation in `xlmeta.Load`.
- [x] **Step 3:** Run `GOWORK=off go test -race ./internal/metacache -count=1`, `check_package_boundaries.py`, and `GOWORK=off go test -short ./...`; commit.

### Task 3.2: Extract `internal/storage/fs` (10 files)

**Files:**
- Move & refactor: `cmd/fs-v1*.go` -> `internal/storage/fs/*.go`
- Introduce `fs.New(ctx, path string, cfg fs.Config) (types.ObjectLayer, error)` injecting `OperationTimeout`, `OSync`, `DefaultStorageClass`, and a narrow `BucketMetadataHooks` interface (eliminating `globalOperationTimeout`, `globalFSOSync`, `globalBucketMetadataSys`, `globalOpenStorDefaultStorageClass`).

- [x] **Step 1:** Audit every `cmd/` helper called by `cmd/fs-v1*.go` (e.g., atomic rename/fsync, conditional-write precondition check, part validation); move shared pure-storage helpers into `internal/storage/internal/` or `internal/storage/types` only where both `fs` and `xl` genuinely share them.
- [x] **Step 2:** Move `fs-v1*.go` and `fs-v1*_test.go` into `internal/storage/fs/`, wire `cmd/server-main.go` to `fs.New(...)`.
- [x] **Step 3:** Run `GOWORK=off go test -race ./internal/storage/fs -count=1`, `check_package_boundaries.py`, and full FS integration tests; commit.

### Task 3.3: Extract `internal/storage/xl` (~60 files: `xlStorage`, bitrot, erasure, static Server Pools, healing, peer/storage/lock REST)

**Files:**
- Move & refactor: `cmd/xl-storage*.go`, `cmd/erasure*.go`, `cmd/bitrot*.go`, `cmd/format-erasure.go`, `cmd/prepare-storage.go`, `cmd/storage-rest*.go`, `cmd/peer-rest*.go`, `cmd/lock-rest*.go`, `cmd/background-heal*.go`, `cmd/data-usage*.go`, `cmd/data-scanner*.go` -> `internal/storage/xl/*.go`. The OSXL adapter is already in `internal/storage/xlmeta`; local namespace locking is already in `internal/storage/lock`.
- Introduce `xl.NewServerPools(ctx, endpoints, cfg xl.Config, deps xl.Deps) (types.ObjectLayer, error)` with explicit `Deps` (logger, metacache, bucket metadata/versioning/lifecycle/replication hooks, storage class, heal config, peer auth signer).

- [x] **Step 1:** Audit all `global*` and `cmd/` symbol references across `xl-storage*`, `erasure*`, `bitrot*`, `*-rest*`, `background-heal*`, and `data-scanner*`. Define `xl.Config` and narrow `xl.Deps` interfaces.
- [x] **Step 2:** Extract in three clean sub-commits (each green):
  - **3.3a:** `internal/storage/xl/disk` (or flat `internal/storage/xl` files): `xlStorage`, `xlStorageDiskIDCheck`, their `WalkDir` methods from `metacache-walk.go`, `internal/storage/xlmeta` integration, bitrot, format-erasure, disk-id checks.
  - **3.3b:** Erasure sets, erasure objects/multipart/heal, static multi-pool `erasureServerPools`, their `listPath`/`streamMetadataParts` methods from `metacache-set.go` and `metacache-server-pool.go`, and `internal/metacache` integration.
  - **3.3c:** Storage/Peer/Lock REST clients & servers, storage REST `WalkDir`/`WalkDirHandler`, backend-neutral `storage/lock` integration, background heal, and data scanner. Every sub-commit builds and tests with no non-local receivers.
- [x] **Step 3:** Verify Phase 3 Exit Criteria: direct/transitive DAG checks; unfiltered `GOWORK=off go test -race ./cmd ./internal/metacache ./internal/storage/... -count=1`; full short tests; live FS + 4-drive Erasure + static multi-pool + CLI/Console integration. Add a real multi-node distributed run exercising remote `storage-rest`, `peer-rest`, and `lock-rest`, distributed locks, successful authenticated calls, auth failures, cancellation/timeouts, restarts, and partial completion. A single-process four-drive test is not distributed evidence. Record any unrun scenario as not verified; commit and update `IMPLEMENTATION-LEDGER.md`.

---

## Phase 4: Extract Control-Plane Domain Services (`internal/iam`, `internal/bucket`, `internal/notify`)

**Objective:** Extract IAM, Bucket/Replication/ILM, and Notification subsystems with explicit dependencies, two-phase construction, and atomic reload ownership. Foundation/support packages were relocated in Phase 2.

### Task 4.1: Extract `internal/iam`

**Files:**
- Move & refactor: `cmd/iam*.go`, `cmd/iam-object-store.go`, `cmd/auth-handler.go` (non-HTTP token/credential verification helpers) -> `internal/iam/*.go`
- Constructor: `iam.NewSys(ctx, deps iam.Deps) (*iam.Sys, error)` taking explicit `ObjectLayer`, `RootCreds`, `OIDCConfig`, `EncryptConfig`, and peer refresh hook (eliminating `globalIAMSys`, `globalActiveCred`, `globalOldCred`, `globalConfigEncrypted`, `globalRefreshIAMInterval`).

- [x] **Step 1:** Separate pure IAM/OIDC/STS credential & policy evaluation from HTTP response writing.
- [x] **Step 2:** Move `iam*.go` and IAM unit tests into `internal/iam/`, wire through `cmd/`.
- [x] **Step 3:** Run `GOWORK=off go test -race ./internal/iam -count=1` and `check_package_boundaries.py`; commit.

### Task 4.2: Extract `internal/bucket` (Metadata, Policy, Versioning, Object Lock, Encryption, Quota, Targets, Lifecycle, Replication, Restore)

**Files:**
- Move & refactor: `cmd/bucket-metadata*.go`, `cmd/bucket-policy.go`, `cmd/bucket-versioning.go`, `cmd/bucket-object-lock.go`, `cmd/bucket-encryption.go`, `cmd/bucket-quota.go`, `cmd/bucket-targets*.go`, `cmd/bucket-lifecycle.go`, `cmd/bucket-replication*.go`, `cmd/transition-*.go` -> `internal/bucket/*.go`
- Keep HTTP handlers in `cmd/` until Phase 5 so domain logic and HTTP transport separate cleanly.
- Preserve focused `BucketTargetSys` sharing between Replication and ILM without creating an over-broad remote-service framework (`AGENTS.md §4`).

- [x] **Step 1:** Audit domain vs. HTTP handler split across `cmd/bucket-*.go` and `cmd/transition-*.go`; inject `ObjectLayer`, `Notify`, `Crypto`, and `StorageConfig` via `bucket.Deps`.
- [x] **Step 2:** Move domain subsystems and their unit/runtime/safety tests into `internal/bucket/`.
- [x] **Step 3:** Run `GOWORK=off go test -race ./internal/bucket -count=1` and `check_package_boundaries.py`; commit.

### Task 4.3: Extract `internal/notify` (Webhook + Ephemeral `listen-notification`)

**Files:**
- Move & refactor: `cmd/notification.go`, `cmd/event-notifier.go` -> `internal/notify/*.go`
- Constructor: `notify.NewSys(ctx, deps notify.Deps)` supporting Webhook persistent targets (`pkg/event/target/webhook.go`) and ephemeral `listen-notification` subscriptions (including `s3:BucketCreated:*` and `s3:BucketRemoved:*`).

- [x] **Step 1:** Move notification orchestration into `internal/notify/` with explicit `ObjectLayer`, `WebhookConfig`, and peer broadcast hooks (eliminating `globalNotificationSys`).
- [x] **Step 2:** Move notification orchestration and tests with explicit dependencies; run its unfiltered race suite and commit.

### Task 4.4: Wire two-phase bootstrap and atomic live reload

**Files:**
- Modify: `cmd/server-main.go` and runtime construction paths (moved into `internal/server.App` in Phase 5).
- Modify: config storage-class/scanner/heal update paths and service constructors.

- [x] **Step 1:** Construct immutable config snapshots/support/storage with unbound hook shells; construct IAM/bucket/notify with the resulting ObjectLayer; bind hooks exactly once; then start background workers and request serving. The runtime owns the logger/REST/config/dialer instances created in Phase 2. Define reverse-order cleanup for every partial failure. Hook shells are not service locators and cannot be rebound after startup.
- [x] **Step 2:** Give one named config owner responsibility for validated immutable snapshots. Propagate snapshots atomically to storage-class and scanner/heal consumers through typed synchronized updates, replacing direct live mutation such as `globalStorageClass.Update`, `scannerCycle.Update`, and `scannerSleeper.Update`. Test reload, restart, concurrent reads, invalid snapshot rejection, and partial startup rollback.
- [x] **Step 3:** Verify Phase 4 Exit Criteria: boundary check; unfiltered `GOWORK=off go test -race ./cmd ./internal/{crypto,iam,bucket,notify} -count=1`; full short tests; live S3/Admin/Console/Webhook/watch/Replication/ILM/Restore/SSE-S3 smoke; reload/restart evidence; update `IMPLEMENTATION-LEDGER.md` and commit.
---

## Phase 5: Protocol Adapters (`internal/s3api`, `internal/adminapi`), `internal/server.App`, and Elimination of `cmd/globals.go`

**Objective:** Move all S3 and Admin v3 Fiber routers/handlers out of `cmd/`, delete `cmd/globals.go`, and shrink `cmd/` to a thin CLI entrypoint (~10–15 files).

### Task 5.1: Extract `internal/s3api`

**Files:**
- Move & refactor: `cmd/fiber_api_router.go`, `cmd/fiber_sts_router.go`, `cmd/fiber_dispatch.go`, `cmd/fiber_middleware.go`, `cmd/fiber_ctx.go`, `cmd/object-handlers*.go`, `cmd/object-conditional-*.go`, `cmd/object-api-options.go`, `cmd/bucket-*-handlers.go`, `cmd/bucket-config-*.go`, `cmd/sts-handlers.go`, `cmd/sts-datatypes.go`, `cmd/sts-errors.go`, `cmd/listen-notification-handlers.go`, `cmd/signature-v4*.go`, `cmd/streaming-signature-v4*.go`, `cmd/api-headers.go`, `cmd/api-errors.go`, `cmd/api-response.go`, `cmd/encryption-v1.go` -> `internal/s3api/*.go`
- Constructor: `s3api.NewHandler(deps s3api.Deps)` holding `ObjectLayer`, `IAM`, `Bucket`, `Notify`, `Crypto`, `Capabilities`, `Config`.
- Explicitly preserve the exact FS / single-pool standalone / single-pool distributed / multi-pool capability matrix and all `X-OpenStor-*` headers.

- [x] **Step 1:** Define `s3api.Deps` and `s3api.Capabilities` (derived directly from backend topology—no globals).
- [x] **Step 2:** Move S3/STS/Listen routers, handlers, auth, conditional-write guards, and their contract/security tests into `internal/s3api/`.
- [x] **Step 3:** Run `GOWORK=off go test -race ./internal/s3api -count=1` and `check_package_boundaries.py`; commit.

### Task 5.2: Extract `internal/adminapi`

**Files:**
- Move & refactor: `cmd/fiber_admin_router.go`, `cmd/admin-*.go`, `cmd/metrics*.go`, `cmd/healthcheck*.go` -> `internal/adminapi/*.go`
- Constructor: `adminapi.NewHandler(deps adminapi.Deps)` serving `/openstor/admin/v3/...`, `/openstor/health/...`, and `/openstor/v2/metrics/...`.

- [x] **Step 1:** Move Admin v3 router, handlers, healthcheck, metrics, and Admin unit tests into `internal/adminapi/` with explicit `Deps`.
- [x] **Step 2:** Run `GOWORK=off go test -race ./internal/adminapi -count=1` and `check_package_boundaries.py`; commit.

### Task 5.3: Introduce `internal/server.App`, delete `cmd/globals.go`, and slim `cmd/`

**Files:**
- Create: `internal/server/app.go` (runtime bootstrap, storage/service/router assembly, TLS/listener lifecycle, graceful shutdown, config reload)
- Delete: `cmd/globals.go` (and any remaining dead wrapper/bridge files)
- Simplify: `cmd/` to ~10–15 files (`main.go`, `server-main.go`, `flags.go`, `build-constants.go`, `startup-msg.go`, `signals.go`, CLI help/tests)

- [x] **Step 1:** Move the Phase 4 two-phase assembly into `internal/server.New(ctx, server.Config)`: immutable snapshots/support/storage first, IAM/bucket/notify second, one-time hook binding, then workers/routers/listeners. Preserve reverse-order partial rollback and atomic reload ownership; delete `cmd/globals.go` only after every consumer is migrated.
- [x] **Step 2:** Delete `cmd/globals.go` and update `buildscripts/check_package_boundaries.py` to remove every temporary baseline/per-phase `cmd` allowlist and confirm the Phase 0 `cmd/jwt` exception is already gone. The final target DAG has no transitional exceptions.
- [x] **Step 3:** Verify Phase 5 Exit Criteria:
  - `ls cmd/*.go | wc -l` reduced from ~454 to ~10–25 files (including tests);
  - `check_package_boundaries.py` passes with zero global-state exceptions;
  - `GOWORK=off go build ./...`, `GOWORK=off go test -short ./...`, `GOWORK=off go test -race ./... -count=1` (unfiltered, including `cmd`);
  - Full `openstor-cli` + `openstor-console` + rclone integration acceptance (`test-real-protocol-ci.py`, `test-core-integration.py`, console profiles `writes`/`settings`/`features`/`native`/`relationship-iam`), plus the mandatory candidate CLI direct/transitive dependency and `go build`/`go test` gate.
- [x] **Step 4:** Commit and record full modularization metrics (before/after `cmd/` file count, package DAG, test evidence) in `IMPLEMENTATION-LEDGER.md`.

---

## Phase 5.5: Cross-Project Dependency Refresh (Go and JavaScript)

**Objective:** After Phase 5 completes, upgrade every Go module and every JavaScript dependency manifest across `openstor/openstor`, `openstor/openstor-cli`, `openstor/openstor-sdk`, and `openstor/openstor-kits` to the latest compatible stable releases available at execution time. Replace archived, deprecated, abandoned, or obsolete packages with maintained canonical alternatives or standard-library equivalents, then verify all four repositories without changing external protocols, OSXL wire bytes, capabilities, licensing boundaries, or retained behavior.

**Baseline at plan time:** 16 Go modules across the four repositories: `openstor` (6, including `mint` fixture modules), `openstor-cli` (1), `openstor-sdk` (3, root plus two example modules), and `openstor-kits` (6, five kit modules plus the generator module). Re-inventory at execution time; every discovered `go.mod` is in scope.

**JavaScript baseline at plan time:** zero `package.json`/lockfile manifests. Existing JavaScript is plain browser/test code (`openstor-cli/internal/console/web/*.js` and `openstor-cli/buildscripts/test-console-web.js`). Re-inventory at execution time; upgrade every manifest found, and if none exist record that verified fact and run the existing JS tests rather than inventing a package manager.

**Known obsolete/archived candidates to evaluate and replace where still present:** `github.com/dgrijalva/jwt-go` (archived; evaluate `github.com/golang-jwt/jwt/v5`), `gopkg.in/yaml.v2` (evaluate `go.yaml.in/yaml/v3`), `github.com/mitchellh/go-homedir` (replace with `os.UserHomeDir`), `github.com/cheggaaa/pb` v1 (evaluate `github.com/cheggaaa/pb/v3`), `github.com/pkg/profile` (evaluate maintained profiling alternative or `runtime/pprof`), `github.com/posener/complete` (evaluate existing `urfave/cli/v3` completion or maintained alternative), `github.com/pierrec/lz4` v2 (evaluate `github.com/pierrec/lz4/v4`), and review `json-iterator/go` and all other direct/indirect packages for current maintenance status. A candidate remains only if migration is impossible or the replacement is unmaintained; record an explicit reviewed exception with rationale rather than leaving a deprecated dependency silently.

### Task 5.5.1: Inventory dependencies and create the upgrade ledger

**Files:**
- Create: `buildscripts/dependency-upgrade-ledger.json` (or equivalent repository-level ledger referenced from `IMPLEMENTATION-LEDGER.md`) listing every Go module and JS manifest, old/latest versions, replacement choice, migration notes, and per-repository evidence.

- [x] **Step 1:** Enumerate every `go.mod`, `package.json`, and lockfile across all four repositories; record Go toolchain and package-manager versions, direct/indirect dependencies, and latest stable versions (`go list -m -u all`; package-manager `outdated`/audit commands where applicable). Do not use pre-release, pseudo-version, or unreleased branches unless a maintained dependency has no stable release; record any such exception.
- [x] **Step 2:** Classify deprecated/archived/abandoned/obsolete packages and select a maintained canonical replacement or standard-library equivalent. Include migration risk, expected API changes, generated-file impact, and license/provenance review.
- [x] **Step 3:** Record baseline build/test evidence for each repository before changes and commit the ledger plan.

### Task 5.5.2: Upgrade Go toolchain and modules; replace obsolete packages

**Files:**
- Modify: all 16 `go.mod` and `go.sum` files under the four repositories; affected imports, codecs, tests, and generated code.
- Modify: `openstor-work/go.work` locally only for working convenience; ensure no repository tracks a `go.work`, and ensure all committed `go.mod` files have no `replace` directives.

- [x] **Step 1:** Upgrade the Go directive/toolchain and every module to the latest compatible stable release; run `GOWORK=off go get -u ./...` and `GOWORK=off go mod tidy` per module with an explicit local module-proxy/version sequence for interdependent `openstor-kits`/`openstor-sdk`/`openstor`/`openstor-cli` modules. Do not publish tags or push branches without explicit approval.
- [x] **Step 2:** Replace every obsolete package selected in Task 5.5.1 across source and tests; remove old imports, indirect requirements, and any compatibility aliases/shims. Regenerate `msgp`/stringer files only for intentionally changed declarations and preserve `pkg/osxl` dependency allowlist (stdlib + `xxhash` + `msgp` only).
- [x] **Step 3:** Verify no `replace`, tracked `go.work`, forbidden `soulteary`/`minio` direct requirement, excluded feature dependency, or unintended module-graph regression remains. Run `GOWORK=off go mod verify`, `go list -m all`, and `go list -m -u all` for every module; document any intentionally retained non-latest transitive pin.
- [x] **Step 4:** Run per-module build/vet/tests and unfiltered race tests for product modules, then full cross-repo Go verification including the candidate CLI gate; commit per repository.

### Task 5.5.3: Upgrade JavaScript dependencies and verify plain JS assets

- [x] **Step 1:** Re-scan all repositories for `package.json`, lockfiles, and JS build scripts. If manifests exist, upgrade their dependencies to latest stable maintained releases using the repository’s package manager, replace deprecated packages, refresh lockfiles, and run install/build/audit/tests. If no manifests exist (current baseline), record the zero-manifest verification and run existing JS checks such as `node openstor-cli/buildscripts/test-console-web.js` plus console browser acceptance tests that do not require a package manager.
- [x] **Step 2:** Verify no remote CDN/runtime dependency or excluded tool was introduced; keep generated browser assets deterministic and preserve Console protocol/UI behavior; commit any JS changes (or record verified no-op with evidence).

### Task 5.5.4: Phase 5.5 cross-project exit gate

- [x] **Step 1:** For every Go module in all four repositories run `GOWORK=off go mod tidy`, `go mod verify`, `go build ./...`, `go vet ./...`, `go test ./...` (or the repository’s full test command), and unfiltered race tests for all product packages; run the mandatory candidate CLI dependency/build/test gate and the Phase 5-level S3/Admin/Console/rclone acceptance matrix after upgrades.
- [x] **Step 2:** Re-run the boundary checker (Phase 5 target DAG with zero exceptions), product license/provenance checks, JS tests, and dependency-ledger completeness check. Confirm every deprecated finding is either replaced or has an explicit approved exception and that no unexpected dependency was added.
- [x] **Step 3:** Record final versions, replacement list, commands, pass/fail evidence, and unverified scenarios in `IMPLEMENTATION-LEDGER.md`; commit all four repositories with clear dependency-upgrade messages. Phase 6 remains blocked until Phase 5.5 completes and is explicitly approved.

---

## Independent Phase 6 Gate: Future `openstor/migrator` Specification

Phase 6 is not an execution phase of this server plan and is not required for Phase 0–5 or Phase 5.5 completion. Its prerequisites from this plan are a valid public `pkg/osxl` (Phase 1), completion of Phase 5.5, and explicit human approval to create the fifth repository. The server must never import, link, bundle, invoke, or copy migrator code; current attribution/provenance and release checks remain mandatory.

A dedicated migrator specification must retain the complete deferred gate:

- Legal/provenance review and supported-source/backend/topology matrices.
- C.3/C.4/C.10: semantic per-key/per-field mapping with defaults/unknown/collision handling; direct and wrapped reserved-prefix validation; typed policy/ARN conversion preserving standard `arn:aws:*` and validating extension namespaces, actions, resources, conditions, principals, target IDs, target configuration, and credentials for authorization equivalence.
- C.5/C.6: local SSE-S3/SSE-C key and encryption-context equivalence; zero-data-plane-reencoding proof for DataDir, erasure index/distribution, M/N/block size, bitrot, logical/actual sizes, ETags, compression/encryption state, parallel arrays, and per-drive consistency. Reject unrepresentable layouts or use authenticated S3 copy separately.
- C.7–C.9: equal-ModTime Object/Delete visibility, null/suspended histories and successor semantics; per-version inline integrity/membership/flags; transition/free-version durable references and target validation, rejecting unsupported states.
- B.14/C.11–C.13: mandatory whole-cluster pre-flight, source-preserving backups, durable journal/resume/rollback with no rollback after target writes, secure manifests, fault injection, and mandatory real-source E2E on clones for every supported source.

The migrator must choose and verify a target contract using supported Admin/S3 reconstruction, minimal target-owned helpers, or a versioned target-format contract. Do **not** create C.2's broad public internal-config/IAM persistence-schema framework during Phases 0–5. Existing public domain packages are reused where sufficient; unsupported semantics fail closed rather than being silently lost.

---

## Summary of Expected Architectural Impact

| Metric | Before (Wave 3 Baseline) | After Phase 1 | After Phase 5 |
| --- | --- | --- | --- |
| `xl.meta` formats supported in server | 5 (`JSON v1`, `XL2 1.0/1.1/1.2`, partial `v1` fallback) | 1 (`OSXL 1.0` only) | 1 (`OSXL 1.0` only) |
| `cmd/*.go` file count | ~400–454 files | ~390 files (`pkg/osxl` extracted; v1 deleted) | ~10–25 files (thin CLI entrypoint) |
| `cmd/globals.go` | ~300+ lines of shared mutable globals | Unchanged (isolated from `pkg/osxl`) | **Deleted** (replaced by `internal/server.App`) |
| `openstor/openstor` license purity | Apache-2.0 | Apache-2.0 (zero AGPLv3) | Apache-2.0 (zero AGPLv3) |
| Migration path | None (manual S3 copy only) | Future migrator can import `pkg/osxl` | Separate Phase 6 specification/gate; not a Phase 5 deliverable |
