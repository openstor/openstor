# Post-S3 Quality Refactor — Phase 2 Evidence

Date: 2026-12-27

Plan: `docs/plans/2026-12-27-openstor-post-s3-quality-refactor.md`
Phase 2 commits: `2f74193` (Task 10), `0571e56` (Task 11), `c072c41` (Task 12).
Phase 2 implementation HEAD: `c072c41`.

## Scope delivered

- Added `multipart.ResolveCompletedPart` with injected logical geometry and extracted the duplicated FS/XL completed-part selection block. FS retains the post-`rwPool.Open` final selected-size check; XL retains its pre-`PartObjectInfoForRead` check, preserving their differing precondition/resource precedence.
- Added `multipart.ApplyCompletionMetadata` and replaced the shared post-checksum completion metadata assembly in FS/XL. FS retains `ledgerIdentity` capture and initiation-time rewriting; XL retains size/modtime/quorum/precondition ordering.
- Added `multipart.AddLogicalPartSize` and replaced the duplicated overflow-checked logical-size accumulation. Minimum-part-size check ordering remains per engine.
- Added focused shared package tests for physical/logical selection, marker/nil-geometry rejection, completion metadata allowlist/ETag/actual-size semantics, and size boundaries/overflow.

## FS completion no-split rationale

`FSObjects.CompleteMultipartUpload` remains a single engine-specific function at 315 raw-line span / 56 structural branches at `c072c41`. Its stale-null check, completion ledger/pending marker, lock/precondition placement, upload-directory cleanup, rollback/append transaction, and publication ordering are FS-only crash-safety logic. Splitting it further would require an engine state machine abstraction without a second consumer; the plan explicitly keeps this as a reviewed no-op while retaining the shared pure validation/metadata helpers. `ErasureObjects.CompleteMultipartUpload` is 258 lines / 41 branches.

## Phase gates G1–G6

All Go commands used `GOWORK=off`; tests used `/home/duanhongyi/.cache/openstor-refactor-tmp` on `/home`.

| Gate | Command | Outcome |
| --- | --- | --- |
| G1 | `gofmt -l .`; `git diff --check`; `go build ./...`; `go vet ./...` | gofmt **PASS**; diff-check **PASS**; build **PASS**; full vet **FAIL only the same four pre-existing `pkg/argon2/blamka_amd64.s` diagnostics**. |
| G2 | `go vet` excluding `pkg/argon2` | **PASS**. |
| G3 normal touched packages | 8-package touched matrix | **PASS**: s3api 281.385s, fs 8.332s, xl 24.376s, multipart 0.006s, bucket 4.095s, types 0.011s, checksum 0.101s, lock 0.006s. |
| G4 race touched packages | 8-package race matrix | **PASS**: s3api 556.762s, fs 15.881s, xl 30.038s, multipart 1.043s, bucket 5.468s, types 1.030s, checksum 2.303s, lock 1.026s. |
| G5 | target boundary/dependency/protected manifest | **PASS**: 88 packages, 0 violations; 186 mutable vars, 0 unexpected; public/CLI contract 0 errors; dependency 14/14; protected manifest diff empty. |
| G6 | snapshot + baseline comparison | **PASS** (schema 1). Metrics compared from baseline: non-test effective `+510`, test effective `+213`; generated lines/files `0` change. |
| Generated check | `GOWORK=off make check-gen` | **Not verified**: pinned `msgp`/`stringer` unavailable. |

## Residual measurement

Phase 2 adds 10 non-test files and 5 test files over the task baseline with net effective line increase (`+510` non-test, `+213` test); this is a structural/shared-helper result, not a line-reduction claim. Generated/protected files remain unchanged; full G3/G4 normal/race suites passed.
