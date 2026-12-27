# OpenStor Server Modularization & `OSXL 1.0` Master Architecture Specification

**Status:** Proposed  
**Date:** 2026-12-24  
**Scope:** OpenStor Apache-2.0 Phases 0–5 plus Phase 5.5 cross-project dependency refresh across `openstor/openstor`, `openstor/openstor-cli`, `openstor/openstor-sdk`, and `openstor/openstor-kits`. The future standalone `openstor/migrator` (GNU AGPLv3) is a separate specification and gate after Phase 5.5; only its public `pkg/osxl` and isolation boundaries are normative here.

## 1. Strategic motivation

After completing the greenfield Wave 1–4 cleanup, `openstor/openstor` still inherits MinIO's monolithic `package cmd` structure (~400+ Go files sharing mutable `global*` state in `cmd/globals.go`) and its older `XL2 1.2` / JSON v1 `xl.meta` format.

This master specification establishes a **single coherent multi-phase architecture** with three goals:

1. **Greenfield Indexed Metadata (`OSXL 1.0`) with zero legacy baggage:** Replace `XL2 1.0`–`1.2` and JSON `xl.meta` v1 (`xlMetaV1Object`, `XLV1`, `LegacyType`) with OpenStor's native indexed format (`OSXL 1.0`) in a standalone leaf package `pkg/osxl`.
2. **Bottom-up modularization of `cmd/`:** Decompose the `package cmd` monolith into strictly acyclic domain packages (`pkg/osxl`, `internal/storage/types`, `internal/metacache`, `internal/storage/{fs,xl}`, `internal/{crypto,iam,bucket,notify}`, `internal/{s3api,adminapi}`) and eliminate `cmd/globals.go` in favor of explicit runtime dependency injection.
3. **Clean license-isolated migration boundary:** Keep `openstor/openstor` strictly Apache-2.0 and free of upstream AGPLv3 code or compatibility workarounds. A future separately approved `openstor/migrator` repository may import `github.com/openstor/openstor/pkg/osxl`; its source conversion, cluster transaction, rollback, and real-source acceptance design is deliberately outside this specification.

## 2. Architectural invariants (non-negotiable)

1. **Explicit allowed-edge DAG (no dependency cycles or numeric-layer fictions):** Only the package edges listed in §3 are allowed. Same-domain edges such as `cmd -> internal/server` and `xl -> metacache` are explicit rather than pretending every dependency targets a strictly lower numeric layer. CI checks both direct imports and transitive dependency closure where upward dependencies are forbidden.
2. **Zero mutable global state in extracted packages:** No new package under `pkg/` or `internal/` may read or write `cmd/globals.go` variables or introduce package-level mutable singleton services. Configuration and collaborators are passed via explicit `Config` and `Deps` structs.
   Static sentinel errors introduced by the S3 modernization are typed constant values (comparable under `errors.Is` and `==`) rather than mutable package variables. Existing reviewed static error sentinel variables remain documented in the ledger allowlist with rationale `static error sentinel value`; new code must not add unlisted mutable package state or mutate approved immutable lookup tables/slices.
3. **No permanent shims or compatibility aliases (`AGENTS.md §3`):** Each phase completes cleanly with one authoritative type/implementation per capability. Temporary aliases used within a single task must be deleted before the phase closes.
4. **Zero legacy `xl.meta` support in `openstor/openstor`:** Once Phase 1 completes, `openstor/openstor` reads and writes `OSXL 1.0` exclusively. Legacy `XL2 1.0`–`1.2`, upstream `XL2 1.3`, and JSON `xl.meta` v1 fail closed.
5. **Declared Apache-2.0 / AGPLv3 engineering isolation:**
   - The planned dependency direction is `openstor/migrator -> github.com/openstor/openstor/pkg/osxl`. This import-direction rule is not a legal-compatibility or clean-room conclusion; migrator-specific legal review belongs to its standalone gate.
   - `openstor/openstor` (Apache-2.0) must **never** import, link, bundle, or invoke `openstor/migrator` or copy AGPLv3 source code. CI checks dependencies, process invocation, and release contents.
   - `openstor/migrator` requires explicit human approval as a fifth repository outside the four core Apache-2.0 product repositories. Current server code and generated/extracted `pkg/osxl` code retain applicable copyright, attribution, NOTICE, SBOM, and provenance records now; these obligations do not wait for Phase 6.
6. **External HTTP/S3/Admin/Console protocol stability:** Phases 2–5 are internal architectural refactorings. S3 SigV4 endpoints, Admin v3 endpoints, `X-OpenStor-*` capability headers, FS/single-pool/multi-pool capability matrices, and `openstor-cli` / `openstor-console` contracts must remain unchanged and verified by existing integration tests after every phase.
7. **Zero unnecessary abstractions (`AGENTS.md §3.7, §4`):** Extract only real domain boundaries with clear responsibilities. Never create `common/`, `util/`, or `misc/` dumping grounds, and never generalize `BucketTargetSys` into an over-engineered remote-service framework.
8. **No speculative migration schema or transport rewrite:** Do not expose internal config/IAM persistence layouts through a new public migration-schema framework during Phases 0–5. Do not rewrite `ObjectLayer` into a transport-neutral contract; explicitly allow the small standard/public dependencies it already uses after their transitive closure satisfies the DAG. Phase 6 must select supported Admin/S3 reconstruction, minimal target-owned helpers, or a versioned target-format contract and fail closed on unrepresentable states.
9. **Phase 5.5 dependency freshness and package replacement:** After Phase 5 completes and before Phase 6, upgrade every Go module and every JS dependency manifest across all four Apache-2.0 repositories to the latest compatible stable releases available at execution time. Replace archived, deprecated, abandoned, or obsolete packages with maintained canonical alternatives or standard-library equivalents; do not retain old packages behind aliases, fallback imports, or compatibility shims. Preserve external protocols, OSXL wire bytes, license/provenance records, and repository boundaries; add no `replace` directives, no `go.work` files, and no excluded features. Current JS assets have no package manifest; the phase must re-inventory JS manifests at execution time, upgrade every manifest found, and if none exist record that verified fact and run the existing JS tests rather than inventing an unnecessary package manager.

## 3. Target package architecture and allowed-edge DAG

### 3.1 Package ownership

| Package | Responsibility and allowed project edges |
| --- | --- |
| `pkg/osxl` | Public OSXL 1.0 leaf format. Standard library plus pinned `xxhash`/`msgp` only; no `cmd` or `internal` dependency. |
| `pkg/s3/checksum` | Public S3 checksum leaf: algorithms, composite/full-object arithmetic, checksum/part-state/upload-identity metadata codecs, logical part-state identity validation, and canonical cross-copy checksum conversion. Standard library plus pinned checksum primitives only; no engine, IAM, `cmd`, or `internal` imports. |
| `internal/jwt` | Low-level JWT primitives moved from `cmd/jwt` before storage contracts. No project imports. Mutable package pools/registries are encapsulated or eliminated during relocation. |
| `internal/storage/lock` | Backend-neutral `RWLocker`, exported dynamic timeout abstraction, and local namespace-lock implementation shared by FS/XL. No engine or control-plane imports. |
| `internal/storage/types` | `ObjectLayer`, `StorageAPI`, storage DTOs/errors, pure datatype methods, `HTTPRangeSpec`, and exported lock types. May import `internal/storage/lock`, standard `net/http`, `pkg/hash`, `pkg/madmin`, `pkg/bucket/replication`, and existing SDK `encrypt`/`tags` leaves only after their transitive closure is approved. It must not import crypto, engines, control-plane services, or `cmd`. |
| `internal/config` | Config schemas/KV and atomic reload snapshots; public/foundation dependencies only. |
| `internal/config/notify` | Notification config parsing; may import `internal/config` and `internal/logger`. |
| `internal/logger` | Application/audit logging; may import `internal/config`. `internal/logger/message/audit` may import `internal/xhttp`; `internal/logger/target/http` may import `internal/logger` and `internal/xhttp`. |
| `internal/xhttp` | HTTP server/listener/headers/dialer; may import `internal/config`. |
| `internal/rest` | Internal peer REST; may import `internal/xhttp` and `internal/logger`. |
| `internal/crypto` | Local master keys, SSE-S3/SSE-C, and ObjectInfo encryption/range helpers converted to free functions; may import `internal/storage/types`, `internal/xhttp`, and `internal/logger`. |
| `internal/storage/multipart` | Shared FS/XL multipart identity, initiation-time version state, selected-algorithm part state, and completion metadata. May import `pkg/hash`, `pkg/s3/checksum`, storage types, `internal/xhttp`, and the narrow public `pkg/bucket/object/lock` leaf for event-hold metadata key/normalization; no engine or control-plane imports. |
| `internal/storage/xlmeta` | Thin OSXL/FileInfo/ObjectInfo adapter below both metacache and XL. May import `pkg/osxl`, `pkg/s3/checksum`, storage types, `internal/xhttp`, and public lifecycle leaves. Versioning/default-storage-class inputs are explicit converter configuration, never globals. |
| `internal/metacache` | Engine-independent listing cache/walk/entries; may import storage types, `internal/storage/xlmeta`, and `internal/logger`. Notification and topology behavior is injected. Engine receiver methods live with their engines. |
| `internal/storage/fs` | FS backend; may import storage types/lock, `internal/storage/multipart`, required config/logger/xhttp support, `pkg/madmin`, and only the additional public storage/domain dependencies explicitly recorded in the Phase 0 ledger. Must not import XL or metacache. |
| `internal/storage/xl` | Erasure/static pools/healing/storage-peer-lock REST; may import storage types/lock, `internal/storage/multipart`, `xlmeta`, `metacache`, support packages, `pkg/madmin`, and only the additional public storage/domain dependencies explicitly recorded in the Phase 0 ledger. Must not import FS or control-plane services. |
| `internal/{iam,bucket,notify}` | Control-plane services; may import storage types, crypto/support, and public domain packages. ObjectLayer and collaborators are constructor-injected. |
| `internal/{s3api,adminapi}` | S3/Admin HTTP adapters; may import control-plane, storage contracts, crypto/support. No `cmd` or `internal/server` imports. |
| `internal/server` | Runtime assembly and reload ownership; may import every internal domain package. |
| `cmd` | Thin CLI entrypoint; may import `internal/server` and public CLI/config packages only. |

The table defines the **final target**, not an immediately valid Phase 0 baseline. Phase 0 generates an exact project-import inventory for every package and subpackage and records baseline, per-phase, and target manifests. Baseline mode is a ratchet: known violations (including `pkg/madmin -> pkg/auth -> cmd/jwt`) may only decrease and no new edge is allowed. Per-phase manifests explicitly permit the temporary `cmd -> pkg/osxl` and `cmd -> internal/{support,storage,metacache,control-plane}` edges needed while callers migrate, and Phase 5 removes every temporary exception. `pkg/osxl` rules activate in Phase 1. Any retained source edge omitted from the table must be added explicitly to the applicable manifest/specification or refactored before the affected move; there is no blanket support-package or public-leaf exception.

`pkg/madmin` is **not** assumed to be a leaf. Today it reaches `cmd/jwt` through `pkg/auth`. Phase 2 first relocates JWT primitives to foundation `internal/jwt`, keeps `pkg/auth`'s public path unchanged, and proves that the resulting `storage/types -> pkg/madmin -> pkg/auth -> internal/jwt` closure contains no `cmd` or higher internal package. If that closure cannot satisfy the DAG, storage-facing DTOs must be narrowed at a real domain boundary instead of adding a blanket exception.

### 3.2 Storage type and method closure

The Phase 0 ledger assigns every referenced type, field, constant, helper, generated codec, and file before extraction. In particular:

- `ObjectLayer`/`StorageAPI` closure includes locking, bloom/filter, healing/data-usage, walk, bitrot, reader, delete, health, HTTP-range, endpoint, and transitioned-object types. Unexported types/fields/constants used across packages are exported or given behavior-preserving accessors; no alias shim remains. The ledger covers **every** external receiver method, not only the original 15 datatype methods: readers, `TransitionedObject.valid`, and metacache methods on XL/REST/erasure receivers are explicit entries.
- `BitrotAlgorithm` methods, pure `GetObjectReader`/`PutObjReader` methods, and genuinely pure `ErasureInfo`/`FileInfo` methods move with their types. Generated MessagePack methods are regenerated in the destination package. `PutObjReader.WithEncryption` becomes a crypto-neutral encrypted-reader/seal-callback operation plus an `internal/crypto` helper; `TransitionedObject.valid` becomes an exported validation method.
- `FileInfo.ToObjectInfo` becomes an `xlmeta` converter with explicit versioning/default-storage-class inputs. Validation and range helpers either move as pure functions or return typed errors while callers retain logging.
- `ObjectInfo.{DecryptedSize,GetDecryptedRange,EncryptedSize,GetActualETag,GetActualSize}` become crypto/caller-side free functions. Only pure compression predicates move with `ObjectInfo`; storage types never import crypto.
- `Endpoint` and `PoolEndpoints` are inventoried from `cmd/endpoint.go`, not `storage-interface.go`. Every `cmd/*.go` file has a move/split/rewrite/delete disposition, including object API utilities/common types, tree walk, endpoint, and routers.

### 3.3 Runtime construction and reload

`internal/server.App` uses a two-phase bootstrap:

1. Construct immutable config snapshots, support services, and storage with unbound hook shells. Construct IAM, bucket, and notification services with the resulting `ObjectLayer`.
2. Bind narrow control-plane hooks into storage exactly once before starting background workers or accepting requests. Start workers only after the complete graph is valid; on partial failure, stop started workers and close resources in reverse order.

Hook shells are not service locators and are immutable after binding. A named config owner publishes validated immutable snapshots atomically. Storage-class and scanner/heal consumers apply each snapshot through typed, synchronized update methods; no package shares mutable config structs or retains startup-only copies that silently go stale. The runtime also owns logger target/audit registries, deployment/log-once state, REST client metrics, storage-class synchronization, and dialer configuration as instances. Phase 2 must not relocate package singleton services and then whitelist them as exceptions.

### 3.4 Separate future migration repository

Only the declared boundary `openstor/migrator -> github.com/openstor/openstor/pkg/osxl` is in scope. The dedicated migrator specification must retain all deferred requirements without making them Phase 0–5 ship gates:

- C.3/C.4/C.10: semantic per-key/per-field mapping, collision/unknown-field handling, direct and wrapped reserved-prefix checks, typed policy/ARN conversion, and authorization/target equivalence for actions, resources, conditions, principals, extension namespaces, target configuration, and credentials.
- C.5/C.6: local SSE-S3/SSE-C key/context equivalence and proof that zero data-plane re-encoding preserves DataDir, erasure index/distribution, M/N/block geometry, bitrot, logical/actual sizes, ETags, compression/encryption state, parallel arrays, and per-drive consistency. Unrepresentable layouts are rejected or copied through authenticated S3 separately.
- C.7–C.9: equal-ModTime latest/delete-marker semantics, null/suspended histories, per-version inline integrity, and transition/free-version references with target validation; unsupported transition states are rejected.
- B.14/C.11–C.13: whole-cluster pre-flight and supported-source matrices, source-preserving backups, durable journal/resume/rollback with no rollback after target writes, and mandatory fault-injection plus real-source E2E on clones for every supported source.

The target contract uses supported Admin/S3 reconstruction, minimal target-owned helpers, or a versioned target format; no new public internal-config/IAM persistence schema is created here.

## 4. Phase summary and dependency order

| Phase | Target Packages | Primary Outcome | Ship-Ready Gate |
| --- | --- | --- | --- |
| **Phase 0** | Boundary checker, complete file/symbol/state ledgers | Freeze baseline, explicit per-phase DAG, CLI public-contract manifest, and mutable-state checks. | Checker tests and live baseline ratchet pass with no new violations; all files/symbols have dispositions. |
| **Phase 1** | `pkg/osxl`, thin `cmd` OSXL adapter | Ship fail-closed OSXL 1.0 and delete legacy formats. | Unfiltered touched-package race tests, storage/healing/transition/metacache tests, public format vectors, zero new deps. This is the migrator's only server-phase prerequisite. |
| **Phase 2** | Foundation/support relocation, `storage/lock`, `storage/types`, `storage/xlmeta` | Relocate `jwt/config/logger/xhttp/rest/crypto` first with instance-owned mutable state; then close and extract storage contracts and shared adapter. | Direct and transitive DAG plus live mutable-state checks pass, storage contract tests and internal-RPC pre/post equivalence pass, full server regression and candidate CLI build/tests pass. |
| **Phase 3** | `internal/metacache`, `internal/storage/fs`, `internal/storage/xl` | Extract listing cache and storage engines with explicit dependencies. | FS/erasure/multi-pool/healing plus real multi-node storage/peer/lock REST acceptance, restarts, auth failures, cancellation, and unfiltered race tests pass. |
| **Phase 4** | `internal/{iam,bucket,notify}` | Extract IAM, Bucket/Replication/ILM/Transition, and Webhook/Listen Notification with two-phase wiring and reload ownership. | IAM/OIDC, Replication/ILM, RestoreObject, Webhook/listen, local SSE, reload/restart/race regressions pass. |
| **Phase 5** | `internal/{s3api,adminapi,server}`, thin `cmd/` | Extract protocol adapters, delete `cmd/globals.go`, finish `App` bootstrap. | Full unfiltered race/build/vet plus CLI/Console/rclone acceptance matrix passes. Phase 6 is not a Phase 5 deliverable. |
| **Phase 5.5** | All 16 Go modules and all JS assets/manifests across `openstor`, `openstor-cli`, `openstor-sdk`, `openstor-kits` | Refresh Go toolchain/modules and JS dependencies to latest stable maintained releases; replace deprecated/archived packages with maintained alternatives or stdlib; record the dependency upgrade ledger. | Every module builds/tests/vets/verifies with no `replace` or tracked `go.work`; no deprecated/archived direct dependency remains without an explicit approved exception; existing JS tests and license/protocol gates pass in all repositories. |

**Independent Phase 6 gate:** after Phase 5.5 and explicit repository approval, a dedicated `openstor/migrator` specification defines legal/provenance review, supported sources, semantic conversion, target-format/API strategy, cluster atomicity/rollback, and mandatory per-supported-source E2E. It does not block completion of Phases 0, 2, 3, 4, 5, or 5.5.

## 5. Detailed specification references

- **Phase 1 wire format & `pkg/osxl` API:** defined completely in `docs/specs/2026-12-24-openstor-xl-meta-indexed.md`.
- **Execution plan (all phases, file lists, tasks, and verification commands):** `docs/plans/2026-12-24-openstor-server-modularization-plan.md` (with Phase 1 task-level detail also mirrored in `docs/plans/2026-12-24-openstor-xl-meta-indexed.md`).

## 6. Risk controls and stop conditions

1. **One server phase per branch/PR series:** Within Phases 0–5 and Phase 5.5, never start Phase N+1 until Phase N passes all unit, `-race`, `go vet`, boundary-check, dependency, and integration gates cleanly. The independent migrator specification follows its own gate.
2. **Global-state audit before every extraction:** Before moving any subsystem out of `cmd/`, enumerate every `global*` reference via `rg`, classify each as `Config` field, `Deps` interface, or dead code, and eliminate it at the extraction boundary.
3. **Preserve internal RPC layouts during relocation:** Keep `msgp` tags, `msgp:tuple` directives, field order, and generator version unchanged. Roundtrip tests are necessary but insufficient for positional tuples; retain lightweight pre/post byte-equivalence or old/new decode evidence for `FileInfo`, `DiskInfo`, and `VolInfo`. Rolling mixed-version upgrades remain unsupported, and any intentional layout change requires an explicit versioned fail-closed rollout. Transient metadata deletion patches are carried in a separate typed `MetadataPatch` request payload rather than adding fields to the `FileInfo` tuple; the `StorageREST` update-metadata version is bumped fail-closed for that transport change and `pkg/osxl` remains unchanged.
4. **Exercise real distributed paths:** Single-process four-drive tests do not cover remote storage/peer/lock REST. Phase 3 requires multi-node integration with remote calls, distributed locks, restarts, authentication failures, cancellation, and partial completion. Race commands are unfiltered for every touched package, including final `cmd`.
5. **No unverified pass claims:** Any scenario not executed in the local environment (including native platforms or multi-host distributed runs) is recorded explicitly as **not verified** in the project implementation ledger. External legacy conversion is reported only by the future migrator project and is never a greenfield server acceptance prerequisite.
6. **Dependency refresh preserves behavior:** Phase 5.5 updates dependency versions and replaces obsolete packages only; it must not alter S3/Admin/Console protocols, OSXL wire format, capability matrices, repository licensing boundaries, or retained feature behavior. Every replaced dependency must have a behavior-preserving migration and its tests rerun without filtering.
