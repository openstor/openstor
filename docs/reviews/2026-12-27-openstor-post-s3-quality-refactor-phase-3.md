# Post-S3 Quality Refactor — Phase 3 Evidence

Date: 2026-12-27

Plan: `docs/plans/2026-12-27-openstor-post-s3-quality-refactor.md`
Phase 3 commits: `bd5741b` (Task 13), `3439ebf` (Task 14), `5451af5` (Task 15), `1edfb02` (Task 16), `a370ebd` (Task 17), `f3a0c07` (Task 15 test-fixture determinism fix found during Phase 3 gate).
Phase 3 implementation HEAD: `a370ebd` for production code; `f3a0c07` for the complete test tree.

## Scope delivered

- Characterized `toAPIErrorCode` sentinel/type/cancellation/Content-Length/unknown/message behavior before conversion, then replaced only exact sentinel dispatch with a function-local fixed ordered array; the large dynamic-type switch, cancellation precedence, unknown scanning/logging, `toAPIError` messages/409 handling, and `packageErrorCodes` remain explicit.
- Reused existing header tokenization/presence primitives in ObjectAttributes and replaced the ten-case checksum algorithm switch with guarded `Algorithm.String()`; kept five-token case-sensitive selection/pagination explicit.
- Added `types.MetadataValueFold`, migrated all exact-key-first production/direct-test call sites, retained `internal/storage/multipart.MetadataValue` as the storage-domain API, and kept no-fast-path/Object Lock/destination lookup variants distinct.
- Extracted `parseEventHoldDurationScalar` while preserving strict JSON, duration validation, retention floors/high-water transitions, and raw folded header semantics.
- Split `Sys.ReplicateObject` into prepare/execute/full/multipart/single/metadata/publish phases with per-version serialization retained in the public method. Every `ObjectReplicationNotTracked` early abort returns `(_, false)` so no status write, stats update, second event, or retry occurs; `replicateNone` already-completed remains no-publish; all successful/failed replication results publish through the final locked metadata update.
- Test-fixture fix: `TestMetadataValueFold` initially used two case-variant keys with a mixed-case query, making the folded-scan assertion map-iteration dependent; corrected to separate exact-priority and single-variant fold cases in `f3a0c07`.

## Phase gates G1–G6

All Go commands used `GOWORK=off`; tests used `/home/duanhongyi/.cache/openstor-refactor-tmp` on `/home` (the `/tmp` tmpfs capacity limitation from baseline).

| Gate | Command | Outcome |
| --- | --- | --- |
| G1 | `gofmt -l .`; `git diff --check`; `go build ./...`; `go vet ./...` | gofmt **PASS**; diff-check **PASS**; build **PASS**; full vet **FAIL only the same four pre-existing `pkg/argon2/blamka_amd64.s` diagnostics**. |
| G2 | `go vet` excluding `pkg/argon2` | **PASS**. |
| G3 normal touched packages | 8-package touched matrix | First run caught only the map-order-dependent `TestMetadataValueFold` fixture; after `f3a0c07` rerun **PASS**: s3api 279.535s, fs 8.378s, xl 23.905s, multipart 0.008s, bucket 3.976s, types 0.015s, checksum 0.107s, lock 0.008s. |
| G4 race touched packages | 8-package race matrix | **PASS**: s3api 563.480s, fs 15.942s, xl 29.806s, multipart 1.038s, bucket 5.385s, types 1.027s, checksum 2.295s, lock 1.022s. |
| G5 | target boundary/dependency/protected manifest | **PASS**: 88 packages, 0 violations; 186 mutable vars, 0 unexpected; public/CLI contract 0 errors; dependency 14/14; protected manifest diff empty. |
| G6 | snapshot + baseline comparison | **PASS** (schema 1): net non-test effective `+497`, test effective `+404` vs Task 1 baseline; generated lines/files `0` change. |
| Generated check | `GOWORK=off make check-gen` | **Not verified**: pinned `msgp`/`stringer` unavailable. |

## Two-cluster replication E2E

Image built from execution HEAD with `Dockerfile.e2e` (`OPENSTOR_BUILD_COMMIT` set to full HEAD) using `podman` because Docker CLI is unavailable. Command:

```bash
podman build -f Dockerfile.e2e --build-arg OPENSTOR_BUILD_COMMIT="$(git rev-parse HEAD)" -t openstor-refactor-e2e:f3a0c077bee3 .
podman run --rm --entrypoint /opt/openstor-e2e/test/e2e/run-replication.sh -e E2E_WORK_DIR=/work -v /home/duanhongyi/.cache/openstor-phase3-e2e-replication:/work openstor-refactor-e2e:f3a0c077bee3
```

First run used `/tmp` for the volume and failed with `no space left on device` (environmental tmpfs exhaustion, including target result write); it was not counted as a code failure. Rerun with the volume on `/home` **PASSED all 6 suites** (`replication-source-large`, `replication-target-large`, `replication-source-event`, `replication-target-event-release`, `replication-source-ssec`, `replication-target-ssec`). Evidence: `/home/duanhongyi/.cache/openstor-phase3-e2e-replication/artifacts/replication-summary.json` and `/tmp/openstor-phase3-gates/e2e-replication-home.log`.

## Residual measurement and next gate

Phase 3 has net effective-line growth over baseline (`+497` production, `+404` tests), reflecting declarative test tables and orchestration helpers; generated/protected files unchanged. No line-reduction claim is made. Phase 4 may proceed only after this evidence is accepted and the worktree remains clean.
