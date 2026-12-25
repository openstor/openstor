# OpenStor S3 API Modernization Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make OpenStor interoperable with current AWS S3 clients through complete checksum support, missing object operations, conditional semantics, 50 TB multipart objects, multipart VersionId, Object Lock event hold, and coordinated SDK/CLI/Console/migrator/website support.

**Architecture:** Add one checksum leaf package and use versioned internal metadata in the existing FS/XL formats. Extend existing storage, IAM, locking and replication paths rather than adding services or compatibility shims. Land additive OpenStor SDK changes first, then server foundations, object operations, event hold, replication, consumers and real-client E2E.

**Tech Stack:** Go 1.27.5, Fiber v3, OSXL/FS JSON, `openstor-kits/crc64nvme`, `zeebo/xxh3`, `cespare/xxhash/v2`, `klauspost/crc32`, AWS SDK Go v2 / JS v3 / boto3, Zola, Helm.

**Spec:** `docs/specs/2026-12-25-openstor-s3-api-modernization-design.md` — read the complete spec, especially §8.0 and §14 mandatory current-code corrections.

## Global Constraints

- Use English for code, tests, comments, plans, reviews and commits. Preserve existing attribution and AGPL/Apache isolation.
- Use `GOWORK=off` for Go commands. No `replace`, `go.work`, legacy aliases, `X-Minio-*` runtime identities, production test flags, or new storage-format migration.
- Server release targets are 64-bit only. SDK 32-bit tests cover `GetObjectAttributes` overflow behavior, not 32-bit server support.
- Keep existing 5 TiB single-PUT and direct CopyObject limits, 5 GiB part/UploadPartCopy limits, and 10,000 parts. The logical multipart object ceiling is 50,000,000,000,000 bytes.
- Conditional DeleteMarker outcome is 412 only on conditional delete paths; conditional writes retain their existing 404 contract through a separate helper.
- A stale suspended `null` completion returns `ConditionalRequestConflict` (409) without changing the newer object.
- SSE-C background replication remains unsupported. SSE-C GetPart is rejected. KMS and other excluded surfaces remain excluded.
- Delete `REVIEW.md` at implementation start. Do not modify unrelated pre-existing website changes or any user work outside the plan.
- Every task is test-first: write a failing test, prove it fails, implement, prove it passes, then commit. Run unfiltered race tests for every touched package before marking the task complete.
- Never report an unexecuted test as passed. Record all evidence and remaining not-verified items in the final report.

## Review Focus

- **EOF and finalization:** signed/unsigned trailer streams must be drained through the final zero chunk and validated before any metadata or rename commits (Tasks 2, 5, 9, 10).
- **Integrity metadata:** Content-MD5 is only a request validator; additional/default object checksum state must survive copy, completion, restart, healing and replication without confusing bitrot (Tasks 2, 4, 10, 11, 16).
- **IAM and lock safety:** new read/delete actions, per-item ETag conditions, CopyObject IfMatch propagation, per-part generation locks and per-version retention locks must deny unsafe operations without falling back (Tasks 6, 7, 11, 13, 15).
- **Version identity:** initiation VersionId/time, completed upload mapping and suspended-null stale completion must never select or delete the wrong object version (Tasks 10, 13, 16).
- **Cross-repository evidence:** CLI/Console default behavior, SDK public contracts, migrator fail-closed behavior, website claims, Mint versions and actual AWS-client E2E must agree (Tasks 1–3, 17–20).

---

## Phase 0 — SDK foundation and public contracts

### Task 1: Align SDK replication identity and remove legacy wire headers

**Files:**
- Modify: `../openstor-sdk/constants.go`, `api-put-object.go`, `api-compose-object.go`, `api-remove.go`, `api-get-options.go`
- Test: `../openstor-sdk/api-replication-headers_contract_test.go`
- Modify: `go.mod`, `mint/run/core/openstor-sdk/go.mod`
- Delete: `REVIEW.md`

**Interfaces:**
- Produces: all advanced replication requests use `X-OpenStor-Source-*`, `x-openstor-force-delete`, and aligned readiness headers. No `X-Minio-*` aliases.

- [ ] **Step 1: Land the approved documents and remove the review scratch file**

```bash
cd /home/duanhongyi/Sources/openstor/openstor
rm REVIEW.md
git add AGENTS.md docs/specs/2026-12-25-openstor-s3-api-modernization-design.md docs/plans/2026-12-25-openstor-s3-api-modernization.md REVIEW.md
git commit -m "docs: add S3 API modernization design and implementation plan"
```

- [ ] **Step 2: Write failing SDK wire-contract tests**

`api-replication-headers_contract_test.go` records actual HTTP requests for advanced PUT, copy, get and delete options. Assert every header is `X-OpenStor-Source-*`, force-delete is `x-openstor-force-delete`, and no header key contains `minio`.

- [ ] **Step 3: Prove the tests fail and implement the migration**

Run: `cd ../openstor-sdk && GOWORK=off go test . -run TestAdvancedReplicationHeaders -count=1`  
Expected: FAIL because current requests emit `X-Minio-Source-*`.

Change only the wire constants and request serialization. Do not add aliases or rename public Go option fields. Keep server `internal/xhttp/headers.go` as the protocol reference.

- [ ] **Step 4: Verify SDK and server header contracts**

Run:
```bash
cd ../openstor-sdk && GOWORK=off go test . -run TestAdvancedReplicationHeaders -count=1
cd ../openstor && GOWORK=off go test ./internal/s3api -run 'Test.*(Replication|SourceHeader)' -count=1
```
Expected: PASS. No legacy header is emitted.

- [ ] **Step 5: Commit**

```bash
cd ../openstor-sdk && git add constants.go api-put-object.go api-compose-object.go api-remove.go api-get-options.go api-replication-headers_contract_test.go
git commit -m "feat: align replication headers with OpenStor protocol"
```

### Task 2: Correct SDK checksum, limits and pagination behavior

**Files:**
- Modify: `../openstor-sdk/checksum.go`, `api-put-object.go`, `api-put-object-multipart.go`, `api-put-object-streaming.go`, `api-list.go`, `upload-limits.go`, `api-get-object-attributes.go`
- Test: `../openstor-sdk/checksum-modernization_contract_test.go`, `api-list-variants_contract_test.go`, `upload-limits_test.go`

**Interfaces:**
- Produces: composite accepts/emits digest and digest-`-N`; auto-checksum preserves user metadata; default SDK object ceiling is 50 TB with 5 TiB unknown-size memory estimation; directory pagination stops on repeated token; attributes reject platform-int overflow.

- [ ] **Step 1: Add failing vectors and request tests**

Cover: `CompositeChecksum` hash-of-raw-digests, optional `-N` matching part count, `applyAutoChecksum` retaining existing user metadata, `x-amz-checksum-algorithm/type` on UploadPart, directory repeated-token termination, 50 TB vs part-layout limits, and `int` overflow on 32-bit builds.

- [ ] **Step 2: Prove the failures**

Run: `cd ../openstor-sdk && GOWORK=off go test . -run 'Test(CompositeChecksum|ApplyAutoChecksum|DirectoryBuckets|UploadLimits|ObjectAttributes)' -count=1`  
Expected: at least metadata loss, pagination and limit/overflow assertions fail.

- [ ] **Step 3: Implement the SDK changes**

Keep public signatures compatible. Add an object-level limit distinct from part-layout capacity and keep the 5 TiB unknown-size memory default. Do not add trailing headers globally in CLI/Console.

- [ ] **Step 4: Run focused and full SDK tests**

Run:
```bash
cd ../openstor-sdk
GOWORK=off go test . -run 'Test(CompositeChecksum|ApplyAutoChecksum|DirectoryBuckets|UploadLimits|ObjectAttributes)' -count=1
GOWORK=off go test ./...
```
Expected: PASS. Also cross-compile/run the 32-bit attributes test where supported; otherwise record it as not verified with the environment limitation.

- [ ] **Step 5: Commit**

```bash
git add checksum.go api-put-object.go api-put-object-multipart.go api-put-object-streaming.go api-list.go upload-limits.go api-get-object-attributes.go '*_test.go'
git commit -m "feat: complete SDK checksum and upload compatibility"
```

### Task 3: Add SDK GetPart, event hold, multipart VersionId and conditional-delete contracts

**Files:**
- Create: `../openstor-sdk/api-get-part.go`, `api-get-part_contract_test.go`
- Modify: `../openstor-sdk/api-object-lock.go`, `api-object-retention.go`, `api-put-object-multipart.go`, `api-s3-datatypes.go`, `api-datatypes.go`, `api-remove.go`
- Test: `../openstor-sdk/api-multipart-version_contract_test.go`, `api-object-event-hold_contract_test.go`, `api-remove_test.go`

**Interfaces:**
- Produces:
  - `type GetPartResult struct { Body io.ReadCloser; ETag, VersionID, ChecksumAlgorithm, ChecksumType, MultipartUploadStatus string; Size int64 }` and `GetPart(ctx, bucket, object, uploadID string, opts GetPartOptions) (*GetPartResult, error)` with range, version, checksum and `x-amz-multipart-upload-status`.
  - Additive `NewMultipartUploadWithResult` / `AbortMultipartUploadWithResult` returning upload ID, VersionId and initiation time; existing string/error signatures remain.
  - Event-hold XML/header DTOs and `RemoveObjectsOptions.UseETag`; when true, each `ObjectInfo.ETag` is serialized as conditional `<ETag>`.
  - VersionId fields on `UploadInfo`, `ObjectPart`, `ListObjectPartsResult` and `ObjectMultipartInfo`.

- [ ] **Step 1: Write failing wire tests**

Assert GetPart uses `?part&partNumber=N&uploadId=ID`, parses range/checksum/status headers, rejects SSE-C, and returns typed NoSuchPart/NoSuchUpload errors. Assert all six VersionId surfaces, event-only/default retention XML, and conditional bulk-delete XML.

- [ ] **Step 2: Prove the new API is missing**

Run: `cd ../openstor-sdk && GOWORK=off go test . -run 'Test(GetPart|MultipartVersion|EventHold|ConditionalRemoveObjects)' -count=1`  
Expected: FAIL because GetPart/event-hold/result contracts are absent.

- [ ] **Step 3: Implement the DTOs and additive methods**

Use existing Core/signature/retry infrastructure. Do not break existing `NewMultipartUpload`, `AbortMultipartUpload`, or `ObjectInfo` consumers. Event-only defaults must not dereference nil Days/Years.

- [ ] **Step 4: Verify SDK and synchronize Mint**

Run:
```bash
cd ../openstor-sdk && GOWORK=off go test ./...
cd ../openstor && python3 buildscripts/test_dependency_versions.py
```
Expected: SDK PASS and Mint/server dependency versions aligned after pinning the additive SDK revision in both `go.mod` files.

- [ ] **Step 5: Commit**

```bash
git add api-get-part.go api-object-lock.go api-object-retention.go api-put-object-multipart.go api-s3-datatypes.go api-datatypes.go api-remove.go '*_test.go'
git commit -m "feat: add modern S3 operation and event hold clients"
```

---

## Phase 1 — Server foundations and safety fixes

### Task 4: Implement the checksum domain package

**Files:**
- Create: `pkg/s3/checksum/algorithm.go`, `reader.go`, `multipart.go`, `metadata.go`
- Test: `pkg/s3/checksum/algorithm_test.go`, `multipart_test.go`, `metadata_test.go`

**Interfaces:**
- Produces:
  - `type Algorithm uint16` and `type ChecksumType uint8` for all ten algorithms and COMPOSITE/FULL_OBJECT.
  - `func (a Algorithm) New() hash.Hash`, `RawSize() int`, `Header() string`.
  - `type PartChecksum struct { Number int; Size int64; Digest []byte }`.
  - `func (a Algorithm) Composite(parts []PartChecksum) (string, error)` and `FullObject(parts []PartChecksum) (string, error)`.
  - Versioned internal metadata codecs for checksum, part state and upload identity.

- [ ] **Step 1: Write published-vector tests**

Cover all ten algorithms, empty/long/streaming data, base64 lengths, CRC64NVME and XXH3/128, composite `-N`, CRC linearization with zero and >4 GiB parts, and metadata round trips. CRC64NVME composite must fail.

- [ ] **Step 2: Prove the package is absent and implement it**

Run: `GOWORK=off go test ./pkg/s3/checksum -count=1`  
Expected: FAIL because the package does not exist.

Use the existing SDK implementations and approved libraries. Composite hashes concatenated raw part digests. FullObject combines CRCs using logical sizes without rereading object data.

- [ ] **Step 3: Verify**

Run: `GOWORK=off go test ./pkg/s3/checksum -count=1` and `GOWORK=off go test -race ./pkg/s3/checksum -count=1`.  
Expected: PASS. Compare full-object results with direct hashes for every test vector.

- [ ] **Step 4: Commit**

```bash
git add pkg/s3/checksum go.mod go.sum
git commit -m "feat: add S3 object checksum primitives"
```

### Task 5: Make streaming/chunked uploads drain and finalize before commit

**Files:**
- Modify: `pkg/hash/reader.go`, `internal/s3api/streaming-signature-v4.go`, `signature-v4-utils.go`, `handler-utils.go`, `internal/storage/types/readers.go`
- Modify: `internal/storage/fs/fs.go`, `internal/storage/xl/erasure-object.go`, `erasure-multipart.go`
- Test: `internal/s3api/streaming-trailer_test.go`, `internal/storage/types/readers_test.go`, `internal/s3api/object-trailer-commit_test.go`

**Interfaces:**
- Consumes: Task 4 algorithms.
- Produces: `types.PutObjReader.FinalizeMetadata func(map[string]string) error`, called after verified EOF and before metadata/rename. Trailer final signature uses `AWS4-HMAC-SHA256-TRAILER` and previous-signature chaining.

- [ ] **Step 1: Write failing end-of-stream and commit tests**

Cover: final zero chunk is consumed, unsigned/signed trailers validate, bad final signature/digest/base64/truncation/extra bytes reject, zero-length FS directory keys validate, and computed metadata is absent on failed validation and present only before successful rename.

- [ ] **Step 2: Prove current truncation skips validation**

Run: `GOWORK=off go test ./internal/s3api ./internal/storage/types ./internal/storage/fs -run 'Test.*(Trailer|Finalize|EmptyObject)' -count=1`  
Expected: FAIL with unvalidated trailer accepted or finalizer not called.

- [ ] **Step 3: Implement the single decoder and finalizer**

The decoder enforces decoded length and performs upstream reads after the last payload byte. `pkg/hash.Reader` does not hide EOF. FS/XL call the finalizer only on normal EOF, before metadata and rename. Fix sticky errors, empty chunk lengths and `aws-chunked` trimming.

- [ ] **Step 4: Verify package and race tests**

Run: `GOWORK=off go test ./internal/s3api ./internal/storage/types ./internal/storage/fs ./internal/storage/xl -count=1` and the same packages with `-race`.  
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add pkg/hash internal/s3api internal/storage/types internal/storage/fs internal/storage/xl
git commit -m "fix: verify streaming trailers before object commit"
```

### Task 6: Fix existing Object Lock authorization and metadata safety

**Files:**
- Modify: `internal/s3api/auth-handler.go`, `bucket-object-lock.go`, `api-headers.go`, `pkg/bucket/object/lock/lock.go`
- Modify: `internal/storage/fs/fs.go`, `internal/storage/xl/erasure-object.go`, `internal/storage/xlmeta/adapter.go`
- Test: `internal/s3api/object-lock-security_test.go`, `pkg/bucket/object/lock/lock_test.go`

**Interfaces:**
- Produces: mode-aware retention authorization, legal-hold enforcement, case-insensitive filtering, event-only `ToRetention`, metadata key deletion, per-version retention locking, and typed S3 XML errors.

- [ ] **Step 1: Write failing security regression tests**

Prove: empty retention plus bypass cannot clear governance without both required permissions; PutObjectRetention cannot be bypassed by Compliance mode; legal-hold errors are not swallowed; lowercase lock keys are filtered; event-only defaults do not panic; PutObjectMetadata can delete keys; retention updates are atomic under `NewNSLock`/`NoLock`.

- [ ] **Step 2: Prove the current defects and implement the fixes**

Run: `GOWORK=off go test ./internal/s3api ./pkg/bucket/object/lock -run 'Test.*(Retention|LegalHold|ObjectLock)' -count=1`  
Expected: FAIL on the identified bypass, filtering, nil and delete-key cases.

Do not weaken existing governance/compliance behavior. Use `api.toAPIError`, one timestamp format, and S3 XML on unsupported topologies.

- [ ] **Step 3: Verify full Object Lock and storage suites**

Run: `GOWORK=off go test ./internal/s3api ./pkg/bucket/object/lock ./internal/storage/fs ./internal/storage/xl ./internal/storage/xlmeta -count=1` and `-race` for those packages.  
Expected: PASS.

- [ ] **Step 4: Commit**

```bash
git add internal/s3api pkg/bucket/object/lock internal/storage/fs internal/storage/xl internal/storage/xlmeta
git commit -m "fix: enforce object lock authorization and metadata safety"
```

### Task 7: Add new IAM actions and authoritative condition values

**Files:**
- Modify: `pkg/bucket/policy/action.go`, `pkg/iam/policy/action.go`, `pkg/bucket/policy/condition/key.go`, action/condition maps
- Modify: `internal/s3api/bucket-policy.go`, `auth-handler.go`
- Test: `internal/s3api/iam-modern-actions_test.go`, `pkg/bucket/policy/action_test.go`, `pkg/iam/policy/action_test.go`

**Interfaces:**
- Produces: `s3:GetObjectAttributes`, `s3:GetObjectVersionAttributes`, `s3:GetIncompleteUpload`, `s3:if-match`, `s3:if-none-match`, `s3:object-lock-event-hold`, `s3:object-lock-event-hold-duration-days` in both registries. GetPart injects resolved `s3:versionid`; per-item DeleteObjects conditions are authoritative.

- [ ] **Step 1: Write failing non-root allow/deny tests**

Cover every new action, versionId=null, missing attributes permission, in-progress versioned GetPart, explicit version purge rejection, header spoofing, per-item ETag values, and event-hold year→365-day conversion.

- [ ] **Step 2: Prove unsupported keys/actions and implement**

Run: `GOWORK=off go test ./pkg/bucket/policy ./pkg/iam/policy ./internal/s3api -run 'Test.*(ModernActions|Condition|GetObjectAttributes|GetPart)' -count=1`  
Expected: FAIL before registration.

Map standard If-* headers explicitly, support per-item overrides, and implement version-action upgrade and missing-key behavior for IAM and anonymous users. Keep wildcard write vs delete permissions distinct.

- [ ] **Step 3: Verify policy and handler tests**

Run: `GOWORK=off go test ./pkg/bucket/policy ./pkg/iam/policy ./internal/s3api -count=1` and `-race`.  
Expected: PASS.

- [ ] **Step 4: Commit**

```bash
git add pkg/bucket/policy pkg/iam/policy internal/s3api
git commit -m "feat: add modern S3 IAM actions and conditions"
```

### Task 8: Close S3 route fallthrough and implement real ListBuckets pagination

**Files:**
- Create: `internal/s3api/bucket-directory-handlers.go`, `internal/s3api/bucket-directory-handlers_test.go`
- Modify: `internal/s3api/fiber_api_router.go`, `api-router.go`, `fiber_dispatch.go`, `fiber_app.go`, `bucket-handlers.go`, `api-response.go`, `utils.go`, `generic-handlers.go`
- Test: `internal/s3api/fiber_route_modern_test.go`, `internal/s3api/bucket-listbuckets-pagination_test.go`, `internal/s3api/utils_test.go`

**Interfaces:**
- Produces: GET+POST session rejection, streamed GetPart before ListParts/GetObject, `//` through rootDispatch, two separate directory-bucket route alternatives, an empty `ListAllMyDirectoryBucketsResult` with 0–1000 max and terminal-token behavior, real ListBuckets pagination, separate 5 TiB single-PUT/CopyObject and 50 TB multipart limits, 64-bit parsing, configured header/body budgets.

- [ ] **Step 1: Write failing route and limit tests**

Cover: `GET /bucket?session` returns 501 not ListObjects; malformed GetPart cannot fall through; `//?max-directory-buckets` uses directory dispatch; directory response is `ListAllMyDirectoryBucketsResult` with empty buckets, 0–1000 validation and terminal token behavior; bare `continuation-token` paginates ListBuckets; direct-copy uses 5 TiB logical ActualSize; part copies use copied length for quota; POST always enforces size/quota; framing overhead is accepted.

- [ ] **Step 2: Prove failures and implement**

Run: `GOWORK=off go test ./internal/s3api -run 'Test.*(ModernRoute|ListBuckets|ObjectSize|PostPolicy)' -count=1`  
Expected: FAIL on the identified routes/limits.

Set Fiber `ReadBufferSize` explicitly and make BodyLimit cover worst-case signed-chunk overhead, or use an independent encoded cap plus decoded limits. Use int64 parsing and constants.

- [ ] **Step 3: Verify route and package tests**

Run: `GOWORK=off go test ./internal/s3api -count=1` and `-race`.  
Expected: PASS.

- [ ] **Step 4: Commit**

```bash
git add internal/s3api
git commit -m "fix: close S3 route fallthrough and pagination gaps"
```

---

## Phase 2 — Checksum write path and multipart identity

### Task 9: Add checksum verification to object writes and all XML configuration bodies

**Files:**
- Create: `internal/s3api/object-checksum-handlers.go`, `request-checksum.go`
- Modify: `internal/s3api/object-handlers.go`, `bucket-handlers.go`, `bucket-lifecycle-handlers.go`, `object-api-options.go`, `auth-handler.go`
- Test: `internal/s3api/object-checksum-write_test.go`, `internal/s3api/configuration-checksum_test.go`, `internal/s3api/postpolicy-checksum_test.go`

**Interfaces:**
- Consumes: Tasks 4, 5 and SDK default behavior.
- Produces: PutObject/UploadPart persistent additional/default checksum, Content-MD5-only request validation without persistent MD5 selection, and flexible Content-MD5-or-checksum integrity for DeleteObjects, PutObjectRetention, PutObjectLegalHold, PutBucketLifecycle and all other `ErrMissingContentMD5` endpoints found by audit.

- [ ] **Step 1: Write failing write-path tests**

Cover all ten algorithms, Content-MD5-only still receiving default CRC64NVME, header/trailer mismatch without commit, and each XML endpoint accepting supported checksum but rejecting missing/bad integrity. Assert DeleteObjects authenticates before XML decoding.

- [ ] **Step 2: Prove failures and implement**

Run: `GOWORK=off go test ./internal/s3api -run 'Test.*(ChecksumWrite|ConfigurationChecksum|PostPolicyChecksum)' -count=1`  
Expected: FAIL on default/new algorithms and XML integrity.

Use one request-checksum parser and Task 5 finalizer. POST validates size/quota and Object Lock inheritance. Audit every `ErrMissingContentMD5` call rather than only the three examples.

- [ ] **Step 3: Verify write and existing S3 suites**

Run: `GOWORK=off go test ./internal/s3api -count=1` and `-race`.  
Expected: PASS.

- [ ] **Step 4: Commit**

```bash
git add internal/s3api
git commit -m "feat: verify S3 checksums across object and XML writes"
```

### Task 10: Persist multipart checksum state, upload identity and VersionId

**Files:**
- Modify: `internal/storage/types/object_interface.go`, `object_datatypes.go`, `internal/storage/fs/fs-multipart.go`, `internal/storage/fs/fs-metadata.go`
- Modify: `internal/storage/xl/erasure-multipart.go`, `erasure-server-pool.go`, `internal/storage/xlmeta/adapter.go`
- Modify: `internal/s3api/object-handlers.go`, `api-response.go`, `object-api-options.go`
- Test: `internal/s3api/multipart-version-checksum_test.go`, `internal/storage/xl/multipart-identity_test.go`, `internal/storage/fs/multipart-identity_test.go`

**Interfaces:**
- Produces:
  - `types.MultipartInitiation{UploadID, VersionID string; Initiated time.Time}` returned by `ObjectLayer.NewMultipartUpload`.
  - Versioned `s3-upload-identity-v1`, part checksum state, VersionId on MultipartInfo/ListPartsInfo/PartInfo, all six VersionId response surfaces.
  - Immutable initiation time while quorum ModTime may advance. Suspended stale null completion returns 409.

- [ ] **Step 1: Write failing multipart identity tests**

Cover every selected-algorithm part digest for both types, composite/full-object final values, initiation VersionId/time on all six responses, restart, `VersionSuspended`, and two suspended null uploads where the older completion is rejected without deleting newer data. Correct existing `Size: fi.Size`, ListObjectParts logical size and quorum error branch.

- [ ] **Step 2: Prove failures and implement**

Run: `GOWORK=off go test ./internal/storage/fs ./internal/storage/xl ./internal/storage/xlmeta ./internal/s3api -run 'Test.*(MultipartIdentity|MultipartVersion|Suspended)' -count=1`  
Expected: FAIL on missing identity/response fields and stale-null behavior.

Update all ObjectLayer implementations and consumers atomically. Freeze version state at initiation, use RFC3339Nano, and preserve immutable createdDate for final current-version ordering.

- [ ] **Step 3: Verify backend and race suites**

Run: `GOWORK=off go test ./internal/storage/fs ./internal/storage/xl ./internal/storage/xlmeta ./internal/s3api -count=1` and `-race`.  
Expected: PASS.

- [ ] **Step 4: Commit**

```bash
git add internal/storage internal/s3api
git commit -m "feat: persist multipart checksum and version identity"
```

### Task 11: Complete CopyObject conditions, size limits and internal metadata matrix

**Files:**
- Modify: `internal/s3api/object-conditional-copy.go`, `object-conditional-match.go`, `object-conditional-delete.go`, `object-handlers.go`
- Modify: `internal/storage/xl/erasure-sets.go`, `erasure-server-pool.go`, `erasure-object.go`, `internal/storage/fs/fs.go`
- Test: `internal/s3api/copy-conditional-metadata_test.go`, `internal/s3api/object-conditional-delete_test.go`

**Interfaces:**
- Consumes: Tasks 7–10.
- Produces: destination-lock If-Match/If-None-Match on CopyObject, propagated XL IfMatch, correct 5 TiB logical CopyObject limit and part quota, self-copy state preservation, new upload identity on cross-copy, composite→full-object checksum conversion where required, and separate DeleteMarker delete(412)/write(404) helpers.

- [ ] **Step 1: Write failing copy and delete-separation tests**

Cover XL sets/pools IfMatch, destination stored-tag authorization, VersionSuspended, self-copy REPLACE preserving state, cross-copy not leaking upload identity, composite multipart copied to a single object with correct full-object CRC, arbitrary-range part copy recompute, and delete-marker 412 only for delete paths.

- [ ] **Step 2: Prove failures and implement**

Run: `GOWORK=off go test ./internal/s3api ./internal/storage/fs ./internal/storage/xl -run 'Test.*(CopyConditional|MetadataMatrix|DeleteMarker)' -count=1`  
Expected: FAIL on IfMatch propagation, metadata and helper coupling.

CopyObject may select a new algorithm. Never preserve a COMPOSITE value as FULL_OBJECT. Do not reread 50 TB merely to combine stored part CRCs.

- [ ] **Step 3: Verify copy/delete suites**

Run: `GOWORK=off go test ./internal/s3api ./internal/storage/fs ./internal/storage/xl -count=1` and `-race`.  
Expected: PASS.

- [ ] **Step 4: Commit**

```bash
git add internal/s3api internal/storage/fs internal/storage/xl
git commit -m "feat: complete conditional copy and metadata preservation"
```

---

## Phase 3 — Read operations

### Task 12: Implement GetObjectAttributes with full wire and IAM contract

**Files:**
- Create: `internal/s3api/object-attributes-handler.go`, `object-attributes_test.go`
- Modify: `internal/s3api/fiber_api_router.go`, `api-response.go`, `api-datatypes.go`, `api-headers.go`
- Test: `internal/s3api/object-attributes-pagination_test.go`

**Interfaces:**
- Consumes: Tasks 4–11.
- Produces: required `x-amz-object-attributes`, current/versioned IAM pair, Last-Modified/version/delete-marker headers, requested XML fields, `PartsCount`, default/clamped 1000 max-parts, marker 0–10000, no HTTP ETag header, SSE-C key handling.

- [ ] **Step 1: Write failing wire/pagination/authorization tests**

Assert required attributes validation, all response headers, no HTTP ETag, default/clamped pagination, next markers, delete-marker behavior, current vs versioned permissions and missing-key 403/404 for IAM and anonymous users.

- [ ] **Step 2: Prove missing operation and implement**

Run: `GOWORK=off go test ./internal/s3api -run 'Test.*(ObjectAttributes)' -count=1`  
Expected: FAIL because no dedicated handler exists.

Reuse ObjectInfo.Parts and stored checksum state; omit Part elements when required by the no-additional-checksum rule.

- [ ] **Step 3: Verify handler and SDK contract tests**

Run: `GOWORK=off go test ./internal/s3api -count=1` and `cd ../openstor-sdk && GOWORK=off go test . -run 'Test.*(ObjectAttributes|GetPart)' -count=1`.  
Expected: PASS, including no unsupported-endpoint error caused by an HTTP ETag.

- [ ] **Step 4: Commit**

```bash
git add internal/s3api
git commit -m "feat: implement GetObjectAttributes"
```

### Task 13: Implement GetPart with generation-safe in-progress and completed reads

**Files:**
- Create: `internal/s3api/object-part-handler.go`, `object-part-handler_test.go`
- Modify: `internal/storage/types/object_interface.go`, `internal/storage/fs/fs-multipart.go`, `internal/storage/xl/erasure-multipart.go`, `erasure-server-pool.go`, `internal/s3api/fiber_api_router.go`
- Test: `internal/storage/fs/getpart-race_test.go`, `internal/storage/xl/getpart-race_test.go`, `internal/s3api/getpart-iam_test.go`

**Interfaces:**
- Consumes: Tasks 5, 7, 8, 10.
- Produces: `GetObjectPart(ctx context.Context, bucket, object, uploadID string, partNumber int, rs *types.HTTPRangeSpec, opts types.ObjectOptions) (*types.GetObjectReader, error)`, upload identity lookup, generation-safe part reads, `IN_PROGRESS|COMPLETED`, range/ETag/checksum/version headers, NoSuchUpload/NoSuchPart, and multi-pool lookup. FS cannot read overwritten historical versions; XL can read an existing historical version.

- [ ] **Step 1: Write failing data and race tests**

Cover in-progress and completed reads, non-consecutive completion rejection, ranges, unknown upload/part, upload-to-version mapping, overwrite/delete, restart, FS historical rejection, XL historical read, non-root GetIncompleteUpload/version permissions, SSE-C rejection, and part replacement during an active partial read.

- [ ] **Step 2: Prove missing read API and implement**

Run: `GOWORK=off go test ./internal/storage/fs ./internal/storage/xl ./internal/s3api -run 'Test.*(GetPart)' -count=1`  
Expected: FAIL because no storage read API exists.

Implement per-part generation locks or immutable snapshots; writers participate. Do not hold the upload lock for the whole stream. Evaluate FS conditions before long merging or delay HTTP 200 emission until known.

- [ ] **Step 3: Verify real streams and race tests**

Run: `GOWORK=off go test ./internal/storage/fs ./internal/storage/xl ./internal/s3api -run 'Test.*(GetPart)' -count=1` and full packages with `-race`.  
Expected: PASS, with no mixed-generation bytes/checksum.

- [ ] **Step 4: Commit**

```bash
git add internal/s3api internal/storage
git commit -m "feat: implement generation-safe GetPart"
```

### Task 14: Expose checksum state on reads and listings without leaking data

**Files:**
- Modify: `internal/s3api/object-handlers.go`, `object-handlers-common.go`, `bucket-listobjects-handlers.go`, `api-response.go`, `api-headers.go`
- Test: `internal/s3api/object-checksum-read_test.go`, `internal/s3api/list-checksum_test.go`

**Interfaces:**
- Consumes: Tasks 4–13.
- Produces: `x-amz-checksum-mode: ENABLED` on Get/Head, correct range/part semantics, and only `ChecksumAlgorithm`/`ChecksumType` in ListObjects/V2/Versions with `s3:ListBucket`. No invented digest listing fields or internal metadata output.

- [ ] **Step 1: Write failing read/list tests**

Cover full/ranged/encrypted reads, absent legacy state, ListBucket-only callers, and internal-state filtering. Event-hold dynamic output has its own tests in Task 15.

- [ ] **Step 2: Prove failures and implement**

Run: `GOWORK=off go test ./internal/s3api -run 'Test.*(ChecksumRead|ListChecksum)' -count=1`  
Expected: FAIL on missing headers/fields or overexposure.

- [ ] **Step 3: Verify**

Run: `GOWORK=off go test ./internal/s3api -count=1` and `-race`.  
Expected: PASS.

- [ ] **Step 4: Commit**

```bash
git add internal/s3api
git commit -m "feat: expose S3 checksums on reads and listings"
```

---

## Phase 4 — Event hold and replication

### Task 15: Implement Object Lock event hold state, policy and POST behavior

**Files:**
- Modify: `pkg/bucket/object/lock/lock.go`, `internal/s3api/bucket-object-lock.go`, `object-handlers.go`, `bucket-handlers.go`, `bucket-policy.go`, `api-headers.go`
- Modify: `internal/storage/fs/fs.go`, `internal/storage/xl/erasure-object.go`, `internal/bucket/object_lock.go`
- Test: `internal/s3api/object-event-hold_test.go`, `pkg/bucket/object/lock/event_hold_test.go`, `internal/s3api/postpolicy-event-hold_test.go`

**Interfaces:**
- Consumes: Tasks 6, 7 and 10.
- Produces: `EventHoldState{Mode RetMode, State EventHoldStatus, Duration EventHoldDuration, ExplicitMin, HighWater, ReleasedAt time.Time}` serialized only in `X-OpenStor-Internal-s3-event-hold-v1`; event-only/default combinations; atomic ON→ON high-water updates; ON→OFF finalization; OFF→ON reset/carry; policy keys; GET/HEAD dynamic output after retention authorization.

- [ ] **Step 1: Write failing state-machine tests**

Cover event-only defaults, explicit-date floor, no-default when any lock header is present, shortening/extension, ON→OFF, OFF→ON, side-effect-free reads, governance bypass, compliance/legal hold, bulk/lifecycle delete, year conversion and POST inheritance.

- [ ] **Step 2: Prove missing semantics and implement**

Run: `GOWORK=off go test ./pkg/bucket/object/lock ./internal/s3api ./internal/bucket -run 'Test.*(EventHold)' -count=1`  
Expected: FAIL on model, transition, policy and deletion cases.

Do not expose internal high-water state. Do not flatten retention errors into MalformedXML. Existing fixed retention behavior remains green.

- [ ] **Step 3: Verify full lock suites and race tests**

Run: `GOWORK=off go test ./pkg/bucket/object/lock ./internal/s3api ./internal/bucket -count=1` and `-race`.  
Expected: PASS.

- [ ] **Step 4: Commit**

```bash
git add pkg/bucket/object/lock internal/s3api internal/bucket internal/storage
git commit -m "feat: implement Object Lock event hold"
```

### Task 16: Replicate checksum/upload identity and event-hold release without loops

**Files:**
- Modify: `internal/bucket/replication.go`, `internal/s3api/object-handlers.go`, `object-api-options.go`
- Modify: `../openstor-sdk/api-put-object.go`, `api-compose-object.go`, `api-remove.go`, `core.go`
- Test: `internal/bucket/replication-modernization_test.go`, `internal/s3api/replication-retention_test.go`

**Interfaces:**
- Consumes: Tasks 1–15.
- Produces: authenticated small replication identity fields, multipart recomputation with original logical part boundaries, `PutObjectOptions.Internal.SourceETag` as `X-OpenStor-Source-ETag` on completion, metadata comparison of checksum/event-hold state, and destination-time event-hold release computation.

- [ ] **Step 1: Write failing replication tests**

Cover: source/destination ETag preserved (no replication loop), part state larger than 8 KiB, >5 TiB multipart even without legacy checksum state, SSE-S3, SSE-C negative case, source WriteLock not held for entire transfer, metadata-only updates, and release final date computed at destination.

- [ ] **Step 2: Prove failures and implement**

Run: `GOWORK=off go test ./internal/bucket ./internal/s3api -run 'Test.*(ReplicationModern|ReplicationRetention)' -count=1`  
Expected: FAIL on missing identity/ETag and retention behavior.

Use stable version/read snapshots and short final locks. Any part/checksum/identity failure remains PENDING/FAILED, never COMPLETED. Preserve SourceVersionID and original upload identity.

- [ ] **Step 3: Verify replication and SDK contract suites**

Run: `GOWORK=off go test ./internal/bucket ./internal/s3api -count=1` and `-race`; then `cd ../openstor-sdk && GOWORK=off go test ./...`.  
Expected: PASS.

- [ ] **Step 4: Commit**

```bash
git add internal/bucket internal/s3api
git commit -m "feat: preserve S3 integrity and event hold during replication"
cd ../openstor-sdk && git add api-put-object.go api-compose-object.go api-remove.go core.go
git commit -m "feat: transport replication integrity and retention state"
```

---

## Phase 5 — Consumers, migrator and documentation

### Task 17: Align CLI and Console behavior, limits and errors

**Files:**
- Modify: `../openstor-cli/cmd/client-s3.go`, retention/cp/mirror files, `internal/storageclient/*`, `internal/consoleapi/*`, `internal/console/web/*`
- Test: `../openstor-cli/cmd/*_test.go`, `internal/storageclient/*_test.go`, `internal/console/*_test.go`, `buildscripts/test-console-web.js`

**Interfaces:**
- Consumes: Tasks 1–16.
- Produces: CLI event-hold options/display and 50 TB client limit without global trailing headers; Console existing completion conditions, 1 GiB default/5 GiB configured limits, safe user-readable event-hold/checksum errors, and no unsupported controls.

- [ ] **Step 1: Write failing CLI/Console tests**

Cover explicit checksum mode, ordinary mode, cp/mirror/retention event hold, client object-limit checks, completion-time create-only behavior, rename/conditional delete, event-hold deletion errors, checksum errors, and Console error type contract (no raw upstream error exposure).

- [ ] **Step 2: Prove failures and implement**

Run:
```bash
cd ../openstor-cli
GOWORK=off go test ./cmd ./internal/storageclient ./internal/console ./internal/consoleapi -count=1
node buildscripts/test-console-web.js
```
Expected: FAIL on missing event-hold options, limit or error mapping.

Do not enable TrailingHeaders globally and do not add an Object Lock UI page unless its full backend/API/i18n/browser tests are included.

- [ ] **Step 3: Verify full CLI and Console acceptance tests**

Run: `GOWORK=off go test ./...`, `node buildscripts/test-console-web.js`, and relevant `buildscripts/console_*acceptance*` suites against the candidate server.  
Expected: PASS; record any environment-specific browser suites not executed.

- [ ] **Step 4: Commit**

```bash
git add cmd internal buildscripts
git commit -m "feat: align CLI and Console with modern S3 behavior"
```

### Task 18: Handle migrator mappings and update website/charts evidence

**Files:**
- Modify: `../migrator/internal/convert/keymap.go`, `object.go`, `sourceformats.go`, tests, `docs/specs/2026-12-25-openstor-migrator-spec.md`, `docs/status.md`
- Modify: `../website/content/topics/limits.md`, `retention.md`, `cli-sdk.md`, `replication.md`, `versioning.md`, `migrator.md`, new `s3-api-compatibility.md`, `_data/nav.yml`
- Review only: `../charts/charts/openstor/values.yaml`, templates, `Chart.yaml`

**Interfaces:**
- Consumes: final server metadata and protocol behavior.
- Produces: validated checksum/upload mappings where provable, explicit rejection for unsupported source event-hold/checksum forms with tests, unchanged TargetFormatVersion unless separately approved, accurate compatibility/limits documentation and bilingual nav, charts unchanged with evidence.

- [ ] **Step 1: Write failing migrator and documentation checks**

Tests prove MinIO bitrot `crc` is never treated as S3 checksum, supported mappings round-trip, unsupported event-hold/checksum forms fail closed, and TargetFormatVersion is unchanged. Website examples describe 50 TB, 5 TiB PUT/copy, 5 GiB parts, event hold and conditional DeleteMarker=412.

- [ ] **Step 2: Prove failures and implement mappings/docs**

Run: `cd ../migrator && GOWORK=off go test ./internal/convert -count=1`  
Expected: FAIL on new source/target metadata cases.

Do not copy unknown reserved keys. Do not import server internal packages or AGPL code into Apache repositories. Keep unrelated website edits untouched.

- [ ] **Step 3: Run all repository verification**

Run:
```bash
cd ../migrator && GOWORK=off go test ./...
cd ../website && zola build && python3 build/check_links.py && python3 build/test_docs_examples.py
helm lint charts/openstor --set auth.existingSecret=openstor-root  # from ../charts, if affected
helm template test charts/openstor --set auth.existingSecret=openstor-root  # if affected
```
Expected: PASS or explicitly recorded not verified with reason. Charts is otherwise unchanged with values/templates evidence.

- [ ] **Step 4: Commit**

```bash
cd ../migrator && git add internal docs && git commit -m "feat: validate modern S3 metadata migration"
cd ../website && git add content _data && git commit -m "docs: describe modern S3 compatibility and limits"
```

---

## Phase 6 — Real-client E2E and final verification

### Task 19: Build and execute the multi-client/topology E2E matrix

**Files:**
- Modify: `Dockerfile.e2e`, `test/e2e/run-e2e.sh`, `test/e2e/topology.json`, `test/e2e/driver/*`
- Create: `test/e2e/awsclients/go-v2/*`, `test/e2e/awsclients/js-v3/*`, `test/e2e/awsclients/boto3/*`, `test/e2e/run-local-matrix.sh`, `test/e2e/run-replication.sh`
- Test: all created client scenarios and `test/e2e/driver/coverage.go`

**Interfaces:**
- Consumes: every previous task.
- Produces: current AWS Go v2 / JS v3 / boto3 default-client evidence, FS/local single-pool success paths, distributed/multi-pool explicit 501 paths, two-cluster replication evidence, and 10,000-part integration evidence using test-binary-only threshold injection.

- [ ] **Step 1: Add failing infrastructure/scenario assertions**

Required scenarios:
  - Each client performs ordinary and multipart upload/download with default checksum settings.
  - All ten algorithms, both trailer forms, listings/attributes/GetPart, conditional copy/completion/delete, multipart VersionId and event hold.
  - Non-root allow/deny for every new IAM action.
  - Restart persistence and negative errors.
  - Replication part state >8 KiB, SourceETag stability, release semantics and SSE-C negative case.
  - 10,000-part integration test; no physical 10,000-part claim on 4×1 GiB.

- [ ] **Step 2: Prove current infrastructure is insufficient and implement it**

Run: `bash test/e2e/run-local-matrix.sh`  
Expected: FAIL because the current image/scripts lack Go v2, JS v3, boto3, FS/local runners and a two-cluster replication runner.

Pin actual client versions in the image and emit machine-readable scenario evidence. Do not mark a scenario covered merely by fixture presence.

- [ ] **Step 3: Execute the full matrix**

Run:
```bash
bash test/e2e/run-local-matrix.sh
bash test/e2e/run-replication.sh
bash test/e2e/run-e2e.sh
GOWORK=off go test ./internal/storage/fs ./internal/storage/xl -run 'Test.*(TenThousandParts|MaxParts)' -count=1
```
Expected: PASS with saved logs and exact client versions. If an environment cannot run a scenario, record it as not verified rather than passed.

- [ ] **Step 4: Commit**

```bash
git add Dockerfile.e2e test/e2e
git commit -m "test: verify modern S3 behavior with AWS clients"
```

### Task 20: Run final gates and adversarial review

**Files:**
- Modify only defects found by review, with tests.
- Create: `docs/reviews/2026-12-25-openstor-s3-modernization-verification.md`

- [ ] **Step 1: Run repository and boundary gates**

```bash
cd /home/duanhongyi/Sources/openstor/openstor
gofmt -l .
git diff --check
GOWORK=off go build ./...
GOWORK=off go vet ./...
GOWORK=off go test -short ./...
GOWORK=off go test -race ./pkg/s3/checksum ./pkg/hash ./pkg/bucket/object/lock ./pkg/bucket/policy ./pkg/iam/policy ./internal/s3api ./internal/storage/types ./internal/storage/fs ./internal/storage/xl ./internal/storage/xlmeta ./internal/bucket -count=1
python3 buildscripts/check_package_boundaries.py
python3 buildscripts/test_dependency_versions.py
```
Expected: PASS with no new boundary/dependency violations. `go test -short ./...` does not replace required touched-package race runs.

- [ ] **Step 2: Run consumer and license gates**

Run full tests in `openstor-sdk`, `openstor-cli`, `openstor-kits` (native/noasm/cgo as applicable), and `migrator`; run `node buildscripts/test-console-web.js`; run website build/link/example checks. Verify no soulteary/minio direct dependency, no AGPL code in Apache repositories, and updated SBOM/NOTICE/provenance where required.

- [ ] **Step 3: Request an independent adversarial review**

Review correctness, security, simplification, missing tests, documentation/licensing and every cross-repository matrix row. Fix Critical/Important findings with tests before proceeding. Do not modify any working tree outside the approved tasks.

- [ ] **Step 4: Record evidence and close**

Write `docs/reviews/2026-12-25-openstor-s3-modernization-verification.md` containing exact commits, tests actually run, client versions, topology/capacity evidence, not-verified items, and cross-repository status. Commit it:

```bash
git add docs/reviews/2026-12-25-openstor-s3-modernization-verification.md
git commit -m "test: record S3 modernization verification evidence"
```
