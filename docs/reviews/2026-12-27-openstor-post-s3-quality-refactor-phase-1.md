# Post-S3 Quality Refactor — Phase 1 Evidence

Date: 2026-12-27

Plan: `docs/plans/2026-12-27-openstor-post-s3-quality-refactor.md`
Execution branch: `post-s3-quality-refactor`
Phase 1 implementation commits: `866855d` (Task 2), `ca9b4a4` (Task 3), `5e0676b` (Task 4), `e8c6944` (Task 5), `b72a2e9` (Task 6), `187f7e7` (Task 7), `10f1bba` (Task 8), `1b695f0` (Task 9).
Phase 1 implementation HEAD: `1b695f0`.

## Scope delivered

- Split `PutObjectHandler`, `CopyObjectHandler`, `PostPolicyBucketHandler`, `DeleteMultipleObjectsHandler`, `PutObjectPartHandler`, `CopyObjectPartHandler`, `CompleteMultipartUploadHandler`, and `GetPartHandler` into operation-local private phases.
- Preserved rebound request state for Object Lock default conditions: `putObjectState.request`, `copyObjectState.request` plus separate `sourceAuthBase`, and `postPolicyState.request`.
- Added shared `validateObjectWriteLayer` and `applyBucketDefaultSSE` only at the three proven Put/Copy/POST consumers.
- Added shared `deleteMetadataFold`, `parseUploadPartQuery`, `uploadIdentityMatchesVersion`, and `validateChecksumStateLogicalSize` with focused tests.
- Kept protocol-specific auth/error precedence, conditional/lock authorization callbacks, reader/compressor/form lifetime ownership, checksum finalization, batch authorization-before-mutation, response commitment, and replication/event order unchanged.
- `GetObjectHandler` remains a reviewed no-op (268 lines at this baseline) per the plan's Main Debt disposition.

## Phase gates G1–G6

All Go commands used `GOWORK=off`; test temp dir was `/home/duanhongyi/.cache/openstor-refactor-tmp` on `/home` (the `/tmp` tmpfs capacity limitation recorded in the baseline report).

| Gate | Command | Outcome |
| --- | --- | --- |
| G1 formatting/whitespace/build/full vet | `gofmt -l .`; `git diff --check`; `go build ./...`; `go vet ./...` | gofmt **PASS** (empty); diff-check **PASS**; build **PASS**; full vet **FAIL (same four pre-existing `pkg/argon2/blamka_amd64.s` diagnostics as baseline; no new diagnostic)**. |
| G2 vet excluding argon2 | `go vet` over all packages except `pkg/argon2` | **PASS** (exit 0). |
| G3 normal touched packages | `go test ./internal/s3api ./internal/storage/fs ./internal/storage/xl ./internal/storage/multipart ./internal/bucket ./internal/storage/types ./pkg/s3/checksum ./pkg/bucket/object/lock -count=1` | **PASS** (all 8 packages; s3api 278.823s, fs 8.465s, xl 23.958s, multipart 0.008s, bucket 3.925s, types 0.013s, checksum 0.106s, lock 0.006s). |
| G4 race touched packages | `CGO_ENABLED=1 go test -race <same 8 packages> -count=1` | **PASS** (all 8 packages; s3api 559.047s, fs 16.050s, xl 29.966s, multipart 1.040s, bucket 5.410s, types 1.027s, checksum 2.313s, lock 1.024s). |
| G5 boundary/dependency/protected diff | target boundary with CLI root; dependency version tests; compare protected manifest | **PASS**: boundary graph 88 packages/0 violations; 186 mutable vars/0 unexpected; public contract 0 errors; CLI gate 0 errors; dependency tests 14/14; protected manifest diff empty (27 files). |
| G6 metrics | `refactor_metrics.go snapshot` and `compare` vs Task 1 baseline | **PASS** (schema version 1; compare exit 0). |
| Generated check | `GOWORK=off make check-gen` | **Not verified**: pinned `msgp`/`stringer` are absent on host. Protected manifest/diff is the accepted fallback evidence. |

## Public handler structure after Phase 1

Measured by `buildscripts/refactor_metrics.go` at implementation HEAD `1b695f0` (span is physical declaration span; branches are structural decisions):

| Handler | Span | Branches |
| --- | ---: | ---: |
| `CopyObjectHandler` | 34 | 8 |
| `PutObjectHandler` | 35 | 8 |
| `DeleteMultipleObjectsHandler` | 16 | 2 |
| `PostPolicyBucketHandler` | 34 | 8 |
| `PutObjectPartHandler` | 29 | 6 |
| `CopyObjectPartHandler` | 37 | 8 |
| `CompleteMultipartUploadHandler` | 33 | 6 |
| `GetPartHandler` | 54 | 11 |
| `GetObjectHandler` (planned no-op) | 268 | 52 |

No scoped public handler remains above the roughly 300-line threshold.

## Phase metrics delta

Compared with the Task 1 baseline (`90922cf` baseline commit's frozen snapshot `/tmp/openstor-refactor-before.json`):

- Non-test Go: files `+10`, raw `+175`, effective `+534`.
- Test Go: files `+3`, raw `+108`, effective `+93`.
- Non-test functions `+43`; test functions `+4`; max non-test function span `-326`; average non-test span `-0.2028`.
- Generated non-test/test files and lines: `0` change; protected manifest unchanged.

Phase 1 **did not achieve a line reduction**: the behavior-preserving decomposition introduced private phase/state functions and focused tests. The plan treats line percentages as measurements rather than quotas; the result is recorded without claiming a saving. Architecture review still considers the operation-local split and removal of massive handlers the intended structural improvement.

## Evidence locations

- Baseline logs: `/tmp/openstor-refactor-baseline/`
- Phase 1 gate logs: `/tmp/openstor-phase1-gates/`
- Baseline snapshot: `/tmp/openstor-refactor-before.json`
- Phase 1 snapshot/delta: `/tmp/openstor-refactor-phase1.json`, `/tmp/openstor-refactor-phase1-delta.json`
- Protected manifests: `/tmp/openstor-refactor-protected-before.txt`, `/tmp/openstor-refactor-protected-phase1.txt`
