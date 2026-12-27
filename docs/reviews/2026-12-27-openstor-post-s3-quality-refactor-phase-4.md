# Post-S3 Quality Refactor — Phase 4 Evidence

Date: 2026-12-27

Plan: `docs/plans/2026-12-27-openstor-post-s3-quality-refactor.md`
Phase 4 implementation commits: `6c6ed1b` (Task 18), `e4f7c04` (Task 19), `3730592` (Task 20), `048aa51` (Task 21).
Phase 4 implementation HEAD: `048aa51`.

## Scope delivered

- Added `buildscripts/compare_test_scenarios.py` plus unit tests for runtime `go test -json` scenario comparison, renames, added identities, missing/disappearing skips, missing/duplicate terminal events, status changes, and ledger schema rejection.
- Task 18: moved/reused `checksumReadRequest` for identical zero-body signed-request wrappers; delegated `ifMatchBackendReader` to `mustGetPutObjReader`, `conditionalMatchStored` to `ifMatchBackendContents`, and `objectAttributesRequest`/`checksumListRequest` to the shared request helper.
- Task 19: added `testResponseHeaderValues` and migrated only the three identical first-match readers (`objectAttributesHeaderValue`, `lifecycleResponseHeader`, `consoleVersionHeaderValue`) plus their call sites; kept skip-empty `getPartWireHeader`/`checksumReadHeader` and first-non-empty `conditionalMatchResponseHeader` separate.
- Task 20: added `putTestObjectSuccess` and migrated exact success-only object seeds (`putSizeTestObject`, `putTaggedObject`, `objectLockSecurityPut`, exact direct seeds); kept negative writes, custom readers, explicit contexts, and versioning inference outside the helper.
- Task 21: added `initiateMultipartWithFirstPart` and migrated the six enumerated empty-options initiate+part-1 flows; completion payloads, races, retries, aborts, and extra parts remain in their original tests.
- Scenario ledger: `.omagents/code-maintenance/phase-4-scenario-ledger.json` (ignored evidence) records the fixture changes; runtime `internal/s3api` normal/race comparisons chained Task 18 → 19 → 20 → 21.

## Scenario preservation evidence

All comparisons used the same unfiltered `go test -json ./internal/s3api -count=1` and `-race` commands with `TMPDIR` on `/home`:

| Comparison | Normal findings / added | Race findings / added |
| --- | --- | --- |
| Task 18 before → after | 0 / 0 | 0 / 0 |
| Task 18 after → Task 19 after | 0 / 1 (`TestTestResponseHeaderValues`) | 0 / 1 |
| Task 19 after → Task 20 after | 0 / 0 | 0 / 0 |
| Task 20 after → Task 21 after | 0 / 0 | 0 / 0 |

No existing test identity, subtest, skip, or status disappeared. The only added identity is the intentional Task 19 helper characterization test.

## Phase 4 gates G1–G6

| Gate | Command | Outcome |
| --- | --- | --- |
| G1 | gofmt/diff-check/build/full vet | gofmt **PASS**, diff-check **PASS**, build **PASS**, full vet **FAIL only the same four pre-existing `pkg/argon2/blamka_amd64.s` diagnostics**. |
| G2 | vet excluding `pkg/argon2` | **PASS**. |
| G3 normal touched packages | 8-package touched matrix | **PASS**: s3api 281.192s, fs 8.384s, xl 24.185s, multipart 0.008s, bucket 4.235s, types 0.015s, checksum 0.103s, lock 0.006s. |
| G4 race touched packages | 8-package race matrix | **PASS**: s3api 558.929s, fs 15.786s, xl 30.051s, multipart 1.039s, bucket 5.281s, types 1.028s, checksum 2.293s, lock 1.026s. |
| G5 | target boundary/dependency/protected manifest | **PASS**: 88 packages, 0 violations; 186 mutable vars, 0 unexpected; public/CLI contract 0 errors; dependency 14/14; protected manifest diff empty. |
| G6 | snapshot + baseline comparison | **PASS** (schema 1). Phase 4 vs Phase 3: test effective `-84`; overall vs Task 1 baseline: non-test effective `+497`, test effective `+320`; generated lines/files `0` change. |
| Generated check | `GOWORK=off make check-gen` | **Not verified**: pinned `msgp`/`stringer` unavailable. |

## Test-package no-op rationale

Phase 4 intentionally limited consolidation to the six exact candidates in `internal/s3api`. FS/XL/multipart and other touched-package test suites were reviewed as no-ops: existing package-local identity/GetPart/multipart helpers are already reused, while remaining similar code encodes distinct FS metadata surgery, XL quorum/replacement semantics, or negative/fail-closed mutation paths. No cross-package test-support package was introduced. The historical 8%–20% test-line aspiration remains unmet and is not a completion gate.

Scoped test effective lines (`s3api` + FS + XL + multipart): baseline 64,615; Phase 4 64,900 (+285 due new focused helper/characterization tests); productive fixture consolidation removed 84 effective test lines from Phase 3 to Phase 4. This is a measured outcome, not a line-quota claim.
