# Compression Cleanup Follow-up Verification

Date: 2026-12-27

Related plan: `docs/plans/2026-12-27-openstor-post-s3-quality-refactor.md`
Base final verification: `docs/reviews/2026-12-27-openstor-post-s3-quality-refactor-verification.md`
Cleanup implementation commits: `4130f5f` (reuse write preflight/decoded-length parsing) and `7bc7d62` (remove redundant state and fixture keep-alives).
Final product/test HEAD: `7bc7d62cdc4fa2d5bed964e566951fcb5c09f383` (short `7bc7d62`).
This addendum's docs-only commit follows it.

## Scope and rationale

The original refactor reduced public handler spans substantially but left +505 non-test and +328 test effective lines over the baseline. A focused audit identified approximately 50 effective lines of safe cleanup, not a route to the historical 8%-20% target. This follow-up implements only those exact candidates; it does not introduce another broad handler framework or delete validation/scenarios.

- Reused `validateObjectWriteLayer` and `applyBucketDefaultSSE` in `PutObjectExtractHandler` and `NewMultipartUploadHandler`, preserving nil-layer/encryption ordering and default-SSE injection order.
- Added `decodedContentLength`, reused in PutObject, PutObjectPart, and Extract, preserving `-1`, empty/missing length, `sizeStr[0] == ""`, parse-error mapping, and rebound-request handling. `TestDecodedContentLength` was written and observed failing before implementation, then passed.
- Removed write-only/redundant fields and assignments: PUT `clientETag`/`hashReaderRaw`/post-encryption `state.reader`, POST `fileName`/`size`/`hashReader`, delete-result `backendAuthorizationFailed`, UploadPart `actualSize`, CopyPart `sourceVersionID`/`logicalSize`, inert `json.Valid`/`xl.ErasureServerPools` test keep-alives.
- Replaced `sourceClosed` with nil-based exactly-once close; `TestObjectReplicationExecutionCloseSourceIdempotent` observed RED on the old implementation and GREEN after the change.
- No new dependency, generated/protected-file change, package-global mutable state, or cross-package test-support library.

## Verification actually run at cleanup HEAD

| Gate | Result |
| --- | --- |
| Focused normal/race | **PASS** for decoded-length, Put/Part/Extract, ObjectAttributes, PostPolicy, DeleteObjects, replication, Object Lock TOCTOU, and cleanup close test. |
| Touched 8-package normal matrix with `go test -json` | **PASS** (s3api 281.169s; all storage/bucket/types/checksum/lock packages ok). |
| Touched 8-package race matrix with `go test -race -json` | **PASS** (s3api 560.451s; all other packages ok). |
| Scenario comparison vs Phase 4 final snapshot | **findings=0** normal and race; only `TestDecodedContentLength` and its four subtests were added. |
| `gofmt -l .`; `git diff --check`; `GOWORK=off go build ./...` | **PASS** (empty formatting, diff-check/build exit 0). |
| Full `go vet ./...` | **FAIL only the same four baseline `pkg/argon2/blamka_amd64.s` diagnostics**; excluding argon2 **PASS**. |
| Target boundary/dependency/protected diff | **PASS**: 88 packages/0 violations, 186 mutable vars/0 unexpected, 0 public/CLI errors, dependency 14/14, protected manifest unchanged. |
| `make check-gen` | **Not verified** (host lacks pinned `msgp`/`stringer`). |
| Local AWS-client matrix | **PASS 11 runs / 88 coverage tags** (`/home/duanhongyi/.cache/openstor-cleanup-e2e-local/artifacts/matrix-summary.json`). |
| Two-cluster replication E2E | **PASS 6 suites** (`/home/duanhongyi/.cache/openstor-cleanup-e2e-replication/artifacts/replication-summary.json`). |
| Independent cleanup review | **APPROVE — no new findings** for `4130f5f`/`7bc7d62`. |

The E2E image was rebuilt from cleanup HEAD; the temporary derived image only adds missing runtime `libatomic1` for the existing JS v3 runner. Distributed four-node E2E and full `go test ./...`/race shards after cleanup were not rerun; their earlier baseline/environment limitations remain explicitly not verified rather than silently passed.

## Metrics

| Metric | Task 1 baseline | Pre-cleanup final | Cleanup final |
| --- | ---: | ---: | ---: |
| Non-test effective lines | 131,399 | 131,904 | **131,855** |
| Test effective lines | 107,917 | 108,245 | **108,307** |
| Scoped S3+FS+XL+multipart test effective lines | 64,615 | 64,908 | **64,951** |
| Generated non-test/test files and effective lines | unchanged | unchanged | **unchanged** |

Cleanup removed **49 non-test effective lines** from the pre-cleanup final, closely matching the audit estimate (~50). Final deltas against Task 1 baseline are **+456 non-test** and **+390 test**; the extra test lines are intentional characterization tests for decoded-length parsing and idempotent close. The historical overall compression target remains unmet, as documented rather than claimed as achieved.

## Conclusion

The accepted result is structural decoupling with a small, evidence-backed cleanup. It is not a large line-reduction success. No new behavior/security/lifetime regression was found by independent review; no merge, push, publication, or sibling repository modification was made.
