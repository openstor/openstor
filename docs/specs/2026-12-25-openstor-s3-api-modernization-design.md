# OpenStor S3 API Modernization Design

**Status:** Approved for implementation planning  
**Date:** 2026-12-25  
**Scope:** OpenStor server, OpenStor SDK, CLI and Console, Kits, migrator, website, charts, and release artifacts  
**Reference baseline:** server working-tree commit `fd562fb` (2026-12-25)

## 1. Intent and approved goals

Bring OpenStor's S3 API close to the current AWS S3 API for general-purpose, self-hosted object storage, while preserving the greenfield product boundary in `AGENTS.md`. The primary goal is interoperability with current AWS SDKs using their default integrity settings.

The approved feature scope is:

1. **Complete object checksum support (B-level):** ten AWS algorithms, header/trailer uploads, multipart composite/full-object semantics, persistence, reads, listings, attributes, and `GetPart`. SSE-S3 and SSE-C are covered where AWS supports them; KMS-specific behavior is excluded.
2. **Implement missing operations and conditional behavior:** `GetObjectAttributes`, `ListDirectoryBuckets`, `GetPart`, conditional `CopyObject` and `CompleteMultipartUpload`, `DeleteObjects` `<ETag>`, and `s3:if-match` / `s3:if-none-match` policy keys.
3. **Raise the logical object ceiling to 50 TB**, without breaking existing large single-PUT users and without making impossible multipart claims.
4. **Multipart VersionId responses** for the six APIs changed by the AWS 2026-11-17 model.
5. **Object Lock event hold (variable retention)** with authoritative dynamic-retention, policy, deletion/overwrite, and replication behavior.

This is not a claim to implement every AWS service.

### Protocol correction to the earlier proposal

AWS destination conditions belong to **`CompleteMultipartUpload`**, not `CreateMultipartUpload`. The earlier proposed initiation-time condition extension is removed. Existing completion-time, destination-lock conditions are retained and strengthened. `CreateMultipartUpload` continues to reject unsupported `If-Match` / `If-None-Match` explicitly. This preserves both the AWS contract and existing Console/SDK consumers, which deliberately send create-only conditions on completion.

## 2. Non-goals and anti-goals

- No SSE-KMS, DSSE-KMS, external KMS, `UpdateObjectEncryption`, or KMS-specific checksum/replication semantics.
- No actual S3 Express One Zone directory buckets, `CreateSession`, `RenameObject`, access points, Object Lambda, `WriteGetObjectResponse`, S3 Tables/Vectors/Metadata, annotations, Inventory/Storage Lens, ABAC, public-access-block/ownership controls, or bucket default storage-class APIs.
- No S3 Select or restoration `SELECT` support.
- No compatibility aliases, legacy storage migration, new disk format, or new global/background service for this feature.
- No silent acceptance of unknown algorithms, malformed trailers, unsupported conditions, unsupported event-hold states, or unknown replication/migration metadata.
- No unapproved reduction of the existing 5 TiB single-PUT limit, and no claim that a 50 TB object can be uploaded in one HTTP request.
- No large per-part metadata map in replication request headers, and no weakening of replication or migration fail-closed behavior.

## 3. Current implementation and selected architecture

### 3.1 Relevant facts verified in code

- `internal/s3api/fiber_api_router.go` is the dispatch authority; unknown query subresources can otherwise fall through to `GetObject` or `ListBuckets`.
- Completed objects support logical `partNumber` reads through `ObjectOptions.PartNumber`. In-progress uploads have metadata/listing but no part-data read API.
- Signed streaming supports only `STREAMING-AWS4-HMAC-SHA256-PAYLOAD`; flexible checksums and both trailing forms are absent.
- FS metadata is JSON; XL metadata uses `FileInfo.Metadata` and OSXL. `ErasureInfo.Checksums` is disk bitrot state, not S3 object checksum state.
- `CopyObject` currently supports destination `If-None-Match: *` but not `If-Match`. `CompleteMultipartUpload` already evaluates destination conditions under its commit lock. `CreateMultipartUpload` rejects conditions.
- XL `PutObjectPart` starts with the upload read lock and upgrades to a write lock before replacement/commit, so `GetPart` needs part-level generation isolation rather than holding the upload lock for its full stream.
- Bulk deletion correlates results through a map keyed by `types.ObjectToDelete`; adding ETag to that key without redesign would corrupt response indices.
- Replication strips `X-OpenStor-Internal-*`; its options are transported through headers. The current Fiber default header buffer is 4 KiB unless configured (the design target is at least 8 KiB), so a 10,000-part checksum map cannot be transported that way.
- Multipart initiation time determines the current version in versioned buckets; XL currently replaces it both on every part update and at completion.
- The Console lives in `openstor-cli`, uses completion-time create-only conditions, has its own bounded uploader and presigned conditional DELETE, and has independent upload/rename limits.
- The SDK already implements the ten algorithms with `openstor-kits/crc64nvme`, `zeebo/xxh3`, and existing CRC/hash dependencies. Its attributes sizes are `int`, its unknown-size layout uses a 5 TiB memory-oriented default, and its maximum part-layout capacity is larger than 50 TB.

### 3.2 Approaches considered

| Approach | Decision |
| --- | --- |
| **Domain leaf package + versioned internal metadata + narrow storage extensions** | **Selected.** One checksum implementation, existing OSXL/FS formats, existing IAM/locks, reviewable storage changes. |
| Duplicate checksum/read logic in each handler/backend | Rejected: divergent algorithms and semantics. |
| New OSXL version and a separate checksum/index service | Rejected: unnecessary format migration and global state. |
| Accept checksum headers without verifying/persisting them | Rejected: fails integrity and B-level goals. |
| Increase multipart part size to reach 50 TB | Rejected: 10,000 × 5 GiB already exceeds 50 TB. |
| Put all replication checksum/part metadata in headers | Rejected: valid multipart state exceeds the 8 KiB header limit. |
| **Recompute part checksums during destination multipart replication** | **Selected.** Standard UploadPart/Complete semantics carry only bounded per-request state and avoid a sidecar service. |

### 3.3 Package and dependency boundaries

Create one focused public leaf package:

- **`pkg/s3/checksum`**: algorithm identifiers, hash constructors, header/trailer parsing, verification, composite/full-object calculation, and metadata codecs. It has no engine, IAM, or storage imports.
- Reuse Go standard hashes and the already-reviewed dependencies `github.com/openstor/openstor-kits/crc64nvme`, `github.com/zeebo/xxh3`, `github.com/cespare/xxhash/v2`, and `github.com/klauspost/crc32`. Move existing indirect requirements to direct server requirements where necessary; do not write new cryptographic implementations or change versions unnecessarily.
- Event hold remains in **`pkg/bucket/object/lock`**; no second object-lock model is created.
- `internal/s3api` may import `pkg/s3/checksum`. `internal/storage/types` uses plain metadata/value fields and does not import it. FS/XL may use it only through explicitly approved public-leaf edges; protocol-layer verification should normally complete before bytes reach engines.
- Record new edges in `buildscripts/architecture-ledger.json` and the corresponding architecture spec if required by the boundary checker. Do not hide them behind a broad exception. The approved narrow public edge `internal/storage/multipart -> pkg/bucket/object/lock` exists only for the canonical event-hold metadata key and copy normalization; no control-plane or crypto dependency is allowed there.
- `pkg/hash.Reader` retains existing MD5/SHA256 and ETag behavior. Flexible checksum readers wrap rather than replace it.

## 4. Checksum design

### 4.1 Algorithm and checksum-type matrix

Support `CRC32`, `CRC32C`, `CRC64NVME`, `SHA1`, `SHA256`, `SHA512`, `MD5`, `XXHASH3`, `XXHASH64`, and `XXHASH128`.

| Algorithm | Single PutObject / part | Multipart `FULL_OBJECT` | Multipart `COMPOSITE` |
| --- | --- | --- | --- |
| CRC32 / CRC32C | Supported | Supported | Supported |
| CRC64NVME | Supported | Supported | **Rejected** |
| SHA1 / SHA256 / SHA512 / MD5 / XXHASH3 / XXHASH64 / XXHASH128 | Supported | Rejected | Supported |

Additional requirements:

- CRC64NVME uses `openstor-kits/crc64nvme`; XXH3/128 use `zeebo/xxh3.New()` / `New128()`. Published vectors cover empty, short, long, and streaming inputs.
- Values are base64-encoded raw digests, not hex. `Content-MD5` is request-body integrity, not the additional object-checksum selection. Only `x-amz-checksum-md5` selects persistent MD5 state. A Content-MD5-only request is verified but does not suppress the selected/default object checksum.
- New uploads without an explicitly selected additional checksum adopt the current S3 default **CRC64NVME/FULL_OBJECT**, including requests that carry only Content-MD5. Existing objects without checksum metadata remain valid and return no invented checksum. This default is explicitly documented because it changes metadata for new writes.
- PutObject uses a full-object checksum. Multipart type selection is fixed at initiation and cannot change during part upload or completion.

### 4.2 Request forms and streaming

Support:

- `x-amz-checksum-algorithm` on `CreateMultipartUpload` and `CopyObject`, including the newer algorithms.
- `x-amz-sdk-checksum-algorithm` and `x-amz-checksum-<algorithm>` where the model uses them.
- `x-amz-checksum-type: FULL_OBJECT | COMPOSITE`.
- `Content-Encoding: aws-chunked` and `x-amz-trailer: x-amz-checksum-<algorithm>`.
- `STREAMING-UNSIGNED-PAYLOAD-TRAILER` and `STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER`.
- Existing unsigned-payload, signed streaming, presigned, POST-policy, and anonymous flows unchanged.

Refactor the existing chunk parser into one state machine with a signature policy and optional trailing reader. It must:

- Classify trailer requests before generic SHA256 verification; never hex-decode the trailer markers.
- Verify seed signature and required signed headers, including `x-amz-decoded-content-length` and signed `x-amz-trailer` where required.
- Verify each signed chunk and the final signed trailer. The final signature uses `AWS4-HMAC-SHA256-TRAILER`, the request timestamp/scope, previous signature, and SHA256 of the canonical trailing-header set, with explicit error mapping.
- Reject malformed chunks, duplicate/conflicting checksum selections, invalid base64/digest length, truncation, over-read, trailing garbage, premature EOF, and cancellation between final data and final trailer.
- Hash decoded object bytes, not `aws-chunked` bytes. Expose the verified value only after the final trailer is consumed and verified; backend commit cannot complete before that point.
- Allow encoded framing/trailer overhead independently of the decoded PUT/part limit. Test both Fiber buffered and streaming bridges with delayed input and cancellation.
- **Drain to real EOF:** `pkg/hash.Reader` must not use a plain `io.LimitReader` that suppresses the final zero chunk/trailer. The decoder enforces decoded length itself and, after the last payload byte, still performs the upstream reads needed to consume the 0-chunk and final trailer and to reject extra bytes. Empty objects and FS directory keys are drained and validated before any directory/metadata commit.
- **Finalize before commit:** `types.PutObjReader` gains a checksum-neutral `FinalizeMetadata func(map[string]string) error` (or equivalent typed finalizer). FS/XL invokes it only after normal EOF and successful trailer verification, before writing `fs.json`/`xl.meta` and before atomic rename. Validation failure aborts commit; computed metadata never depends on a storage-to-checksum package import.

### 4.3 PutObject, UploadPart, DeleteObjects, and copies

- PutObject and UploadPart verify supplied additional checksums and persist them, or compute the selected/default algorithm and return it. Content-MD5 is verified as a request validator but is not persisted as `x-amz-checksum-md5` state. Mismatch leaves no committed object/part.
- `DeleteObjects` accepts `Content-MD5` **or any supported checksum header** as request-body integrity. Verify before XML deletion processing; retain the defined error when neither is present. The current bug that decodes the XML body before authentication/digest validation is fixed by authenticating and installing the digest reader before reading the body.
- The same flexible request-body integrity rule applies to `PutObjectRetention`, `PutObjectLegalHold`, `PutBucketLifecycle`, and every other S3 XML configuration endpoint found by a complete `ErrMissingContentMD5` audit. Current AWS SDK default checksum settings must not require clients to re-enable Content-MD5.
- `POST Object` has an explicit policy: validate the request and selected/default checksum using the supported POST fields/headers, inherit Object Lock defaults only under the documented rules, and never accept an unvalidated body merely because no `content-length-range` policy exists. POST also enforces the single-request limit and bucket quota.
- Whole-object copies with unchanged bytes and algorithm preserve checksum state. `CopyObject` can select a new algorithm through `x-amz-checksum-algorithm`; then recompute over destination logical bytes.
- `UploadPartCopy` computes the destination part checksum over the copied logical bytes. An arbitrary range cannot reuse a source full-object/part digest. Encryption/compression changes follow the same rule. Metadata-only replacement with unchanged bytes preserves state.
- Checksums cover logical plaintext bytes before configured compression/encryption on writes and after decompression/decryption on reads.

### 4.4 Multipart completion and checksum persistence

Persist algorithm, type, object digest, per-part digests, logical part sizes, and upload identity as versioned internal metadata. Static identity is created at initiation; part boundaries/checksums are updated transactionally on each part upload/replacement and at completion.

- **COMPOSITE:** concatenate raw part digests in ascending part order, hash that concatenation once using the selected algorithm, base64-encode the resulting digest, then append `-N`: `base64(H(concat(rawPartDigests))) + "-" + N`.
- **FULL_OBJECT:** support only CRC32, CRC32C, and CRC64NVME. Combine stored part CRC values using logical part lengths and CRC linearization, not a digest concatenation. Do not reread or decrypt up to 50 TB during completion.
- Reuse the SDK's `CompositeChecksum` / `FullObjectChecksum` implementations and published vectors to pin identical behavior. Composite responses include `-N`. Completion input accepts both the digest-with-`-N` and digest-without-suffix forms (when present, N must match the selected part count), because current S3 and the existing OpenStor SDK accept/send both; the SDK's metadata replacement and optional suffix handling are corrected without breaking its existing requests.
- `UploadPart` compatibility includes the matching `x-amz-checksum-algorithm` and `x-amz-checksum-type` headers emitted by the OpenStor SDK. They must agree with initiation rather than being rejected merely for appearing on that operation.
- Validate selected parts' algorithms/types and all supplied completion values. Whenever an additional/default checksum applies, **both COMPOSITE and FULL_OBJECT** require exactly one selected-algorithm checksum for every completed part in the completion XML. Reject missing, mixed, or multiple digests and require consecutive part numbers. Only legacy uploads without checksum state are exempt.
- Handle `x-amz-mp-object-size` when supplied, CreateMultipartUpload checksum response headers, and the consecutive-part-number requirement for completed `GetPart`.
- Validate final logical object size and checksum **before rename/commit**, never merely “after completion.” A mismatch leaves the in-progress upload intact and produces no final object.
- Preserve state through FS/XL completion, healing, restart, metadata-only updates, retention changes, transition/restore, and replication. Existing objects without state remain valid.

Use versioned `X-OpenStor-Internal-*` metadata keys such as `s3-checksum-v1`, `s3-part-checksums-v1`, and `s3-upload-identity-v1`. They are never user-editable and are not confused with bitrot metadata. No OSXL version change is introduced.

**Internal metadata copy matrix:** a self-copy with `MetadataDirective: REPLACE` preserves the stored validator, per-part checksum state, upload identity and Object Lock/event-hold state because the logical object identity and bytes are unchanged. A cross-object `COPY` gets a new upload identity and must not copy `s3-upload-identity-v1`; part checksum state is retained only when logical bytes and boundaries are unchanged, otherwise recomputed. Event-hold/duration state follows the S3 copy/retention semantics, while stale high-water/release timestamps are recomputed rather than leaked. The current FS/XL whitelist must not erase these fields on self-copy or leak identity/state into a new object. GetObjectAttributes returns `<ETag>` in XML but **must not set an HTTP ETag header**, because the existing SDK interprets that header as an unsupported endpoint.

### 4.5 Reads, listings, and attributes

- `GetObject` and `HeadObject` honor `x-amz-checksum-mode: ENABLED` and return stored checksum/type only when the response's full logical content semantics permit it. Range and part responses follow AWS applicability rules.
- `ListObjects`, `ListObjectsV2`, and `ListObjectVersions` include only the standard `ChecksumAlgorithm` and `ChecksumType` fields when stored. They do **not** include arbitrary per-object digest values and use `s3:ListBucket` authorization, not per-object read permission.
- `GetObjectAttributes` requires `x-amz-object-attributes` containing only `ETag`, `Checksum`, `ObjectParts`, `StorageClass`, and `ObjectSize`; unknown or missing selections are rejected. It returns `Last-Modified`, the selected `x-amz-version-id` when applicable, and the correct delete-marker status/headers. `x-amz-max-parts` defaults to 1000, rejects negative/non-numeric values, and clamps values above 1000 to 1000. `x-amz-part-number-marker` accepts integers 0–10,000 and starts after that part.
- The response body contains only the requested `ETag`, `Checksum`, `ObjectParts`, `StorageClass`, and `ObjectSize`. `ObjectParts` contains `TotalPartsCount` serialized as `PartsCount`, `IsTruncated`, `MaxParts`, `PartNumberMarker`, `NextPartNumberMarker`, and part number/size/checksum fields. Without an additional object checksum, follow AWS's rule for omitting `Part` elements rather than inventing them. The existing SDK's unconditional `Last-Modified` parsing is covered by contract tests.
- SSE-S3 and SSE-C are covered where supported. SSE-C metadata retrieval uses the existing customer-key path and fails closed without a valid key. `GetPart` itself rejects SSE-C because AWS excludes it.
- `GetPart` returns the selected part's checksum, not a full-object checksum for a partial body. Ranged responses return `206` with `Content-Range` and correct `Content-Length`.

## 5. New operations and IAM contracts

### 5.1 Routes and explicit rejection

Register before generic fallbacks:

- `GET /{bucket}/{object}?attributes` → `GetObjectAttributesHandler`.
- Root `GET` with `max-directory-buckets` or the tolerated explicit `directory-buckets` marker → `ListDirectoryBucketsHandler`. Dispatch precedes `ListBuckets`. A bare `continuation-token` remains `ListBuckets` because that token is also a standard ListBuckets parameter; token-only `ListDirectoryBuckets` is inherently ambiguous and is not claimed as a supported unambiguous form.
- `GET /{bucket}/{object}?part&partNumber=N&uploadId=ID` → `GetPartHandler`. The `part` marker is required; completed-object `?partNumber=N` without `part` remains ordinary GetObject behavior.
- `GET` **and** `POST /{bucket}?session`, plus `PUT /{bucket}/{object}?rename` → explicit 501; no accidental STS/PostPolicy/PutObject fallback. AWS `CreateSession` uses GET, so rejecting only POST would incorrectly fall through to ListObjects.
- `GetPart` uses `s3RouteStream`, registered before `listobjectparts` and `getobject`. Its route matches the presence of `part` first; the handler then strictly validates `partNumber` and `uploadId` and returns an error without falling through. A 5 GiB part is never buffered.
- Root `//` uses the same `rootDispatch` as `/`, so directory-bucket parameters cannot bypass it through `listBucketsDoubleSlash`.

Excluded annotation/metadata/encryption operations sharing ordinary paths get precise rejection rules where identifiable. Unknown operations fail closed with S3 errors, not object content or listings.

### 5.2 IAM actions and conditions

Add to both bucket and IAM policy registries and action/condition maps:

- `s3:GetObjectAttributes` and `s3:GetObjectVersionAttributes`.
- `s3:GetIncompleteUpload`.
- `s3:if-match` and `s3:if-none-match`.
- `s3:object-lock-event-hold` and `s3:object-lock-event-hold-duration-days`.

`GetObjectAttributes` requires `s3:GetObject` **and** `s3:GetObjectAttributes`; with `versionId`, it requires `s3:GetObjectVersion` **and** `s3:GetObjectVersionAttributes`. Preserve the ListBucket-dependent missing-key 403/404 behavior.

The read authorization matrix is explicit: an unversioned/in-progress upload without a reserved version uses `s3:GetObject`; a versioned upload or a request selecting a version uses `s3:GetObjectVersion`; **every in-progress GetPart additionally requires `s3:GetIncompleteUpload`**. Completed reads use `s3:GetObject` or `s3:GetObjectVersion` according to the selected version. Non-root allow/deny tests cover each row, including `versionId=null`.

Policy values are derived from actual request values and current stored state. Non-root allow/deny tests are mandatory for every new action.

`bucket-policy.go` explicitly maps standard `If-Match` and `If-None-Match` headers rather than only `x-amz-*` headers; batch deletion supplies per-item overrides. `GetPart` injects the VersionId resolved from upload identity into `s3:versionid`, and Object Lock defaults are injected only when inheritance applies. `GetObjectAttributes` version-action upgrade and missing-key 403/404 behavior apply to both IAM and anonymous users. Existing `If-Match: *` write authorization remains `s3:GetObject` + the write action, while wildcard delete requires only delete permission. Update both policy registries and `condition.AllSupportedKeys` together so CommonKeys are not rejected.

### 5.3 `ListDirectoryBuckets`

OpenStor has no directory-bucket resource type; this operation is a compatibility adaptation using existing SigV4 S3 credentials, not S3 Express session credentials.

- Return `ListAllMyDirectoryBucketsResult` with an empty `<Buckets/>`; never return ordinary buckets as directory buckets.
- Validate `max-directory-buckets` in 0–1000 and continuation-token length 0–1024.
- A request with no token returns an empty continuation token. AWS includes a supplied token in the response; therefore a supplied nonempty token is echoed even on the terminal empty page.
- The existing SDK loops on any nonempty returned token. Add a repeated-token/no-progress guard so echoing a terminal token cannot loop forever. Test nonempty tokens and `max-directory-buckets=0`.
- Ordinary `ListBuckets` keeps its own operation identity. Implement the currently missing `max-buckets`, `prefix`, continuation-token and response fields; `bucket-region` accepts only the configured OpenStor region. Tests prove that bare token pagination is never routed to the empty directory-bucket result. The two directory-bucket route alternatives (`max-directory-buckets` and explicit marker) are separate rules because route queries are ANDed.
- Document that S3 Express endpoints, `s3express:ListAllMyDirectoryBuckets`, and `CreateSession` remain unsupported.

### 5.4 `GetPart`

Add a narrow storage contract:

```go
GetObjectPart(ctx context.Context, bucket, object, uploadID string, partNumber int, rs *HTTPRangeSpec, opts ObjectOptions) (*GetObjectReader, error)
```

The selected `ObjectInfo` describes the logical part and its checksum metadata.

- In-progress uploads read from the existing FS/XL multipart layout. Completed uploads resolve a persisted **upload identity** containing upload ID, bucket/object, selected VersionId/null state, initiation time, encryption/storage-class state, and completion state. Part state is updated transactionally.
- An upload ID resolves only to the version created by that upload, including a non-current historical version. Never guess by object name/current version. A purged version or missing mapping fails explicitly. Pre-change uploads without a mapping are rejected rather than guessed.
- Persist identity through completion, restart, healing, and replication. Cleanup removes it only with the associated version.
- Reject non-consecutive completed part lists, unknown uploads/parts with the defined `NoSuchUpload` / `NoSuchPart` errors, and archived/transitioned or SSE-C objects with the documented errors.
- Return `x-amz-multipart-upload-status: IN_PROGRESS | COMPLETED`, ETag, storage class, selected `x-amz-version-id`, checksum when requested, and correct full/range response headers.
- Range is within the selected part; validate part numbers 1–10,000 and ranges.

**Concurrency:** use a per-part generation/read-write lock or an immutable snapshot whose lifetime is protected until reader close. XL upgrades the upload read lock to a write lock before replacing metadata, so holding the upload read lock would block all other part commits as well as complete/abort. FS currently lacks equivalent upload locks. Define one FS/XL upload+part lock or immutable-generation protocol with writers participating; do not rely on the upload read lock. Active partial reads cannot mix generations or pair old bytes with new checksums. Abort/complete/replacement/cancellation tests run on both backends.
- Multi-pool selection locates the upload's existing pool for in-progress reads and searches version metadata for completed uploads; it does not create a new upload in an unrelated pool. FS has no historical versions, so after overwrite the old completed upload identity fails explicitly; XL can read an existing historical version.
- FS conditional completion preconditions are evaluated before long part merging, or whitespace/200 emission is delayed until conditions are known, preventing a successful HTTP 200 from hiding a later 412.

### 5.5 Conditional CopyObject and CompleteMultipartUpload

Extend existing condition helpers and backend precondition callbacks:

- Accept one strong ETag or `*` for destination `If-Match`, and `*` for destination `If-None-Match`. Reject weak/list validators, combined headers, explicit-version/replication combinations, and anonymous/unsigned use.
- Copy source `X-Amz-Copy-Source-If-*` conditions remain distinct. Destination authorization and ETag comparison occur under the destination write lock; self-copy rechecks `CopySourceExpected`.
- `ErasureSets.CopyObject` and `ErasureServerPools.CopyObject` explicitly propagate `IfMatch` into their constructed put options. `CopyObjectHandler` supplies `VersionSuspended` whenever needed and performs destination tag-dependent `GetObject` + `PutObject` authorization under the same lock.
- CompleteMultipartUpload rechecks the destination condition under its commit lock. Existing OpenStor SDK and Console completion-time create-only semantics remain valid.
- No initiation-only condition is introduced. Unsupported topologies fail explicitly; no unconditional fallback.

### 5.6 DeleteObjects `<ETag>` and condition keys

- Add XML `<ETag>` to `types.ObjectToDelete`, with a separate non-XML per-item `ObjectIfMatchCondition`. Accept one strong tag or `*`.
- Strong ETag checks require `s3:GetObject` plus `s3:DeleteObject`; wildcard existence checks require only delete permission. Evaluate stored tags and authorization per item under the delete lock.
- Conditional ETag evaluation always targets the **current live version**, including on versioned buckets. `ETag` plus `VersionId` is rejected before any mutation; this avoids evaluating a historical ETag or purging a historical version with only `s3:DeleteObject`. If that combination is implemented later, the purge additionally requires `s3:DeleteObjectVersion`; unconditional versioned deletion behavior is unchanged.
- Extend bulk `ObjectLayer.DeleteObjects` to evaluate per-item conditions while holding the existing bulk/per-object write lock. Do not precheck and then unconditionally delete.
- Replace response correlation with original request indices, not `map[types.ObjectToDelete]int`. Exact duplicate entries execute once and mirror the same result to each original index. Conflicting conditions for the same key/version are rejected with one whole-request 400 before mutation; no per-item `InvalidArgument` is silently discarded by the SDK.
- **Unify conditional DeleteObject/DeleteObjects semantics:** a current delete marker produces per-item `PreconditionFailed` (412), while an absent current object produces per-item `NoSuchKey` (404); independent entries do not roll back. This deliberately corrects the existing DeleteObject 404 behavior and the website text to match the AWS conditional-delete contract. Invalid combinations are rejected at request level, not hidden as per-item success.
- Repair the existing bulk-delete zero-value response-index bug, FS's conversion of missing objects into `<Deleted>`, and XL's conditional lookup/transition cleanup ordering. Conditional checks run before transition cleanup and disk version deletion. Replication-bucket rejection uses the same `getReplicationConfig` decision as single DeleteObject, not merely `hasReplicationRules`.
- Conditional deletion with replication-enabled buckets retains the existing fail-closed exclusion unless replication metadata derivation is moved under the same lock. Lifecycle, retention, and delete-marker semantics remain covered.
- `s3:if-match` / `s3:if-none-match` come from actual headers; for batch entries they are evaluated per item, not from the first object or a spoofable query/header. Unsupported action/key combinations fail policy validation.

## 6. 50 TB object size

Define the logical object ceiling as **50 TB = 50 × 10^12 bytes** (45.474735 TiB).

- Keep multipart maximum **5 GiB per part** and 10,000 parts. Their actual capacity is **53,687,091,200,000 bytes = 53.6870912 TB = 48.828125 TiB**, already above the 50 TB object ceiling.
- **Preserve the existing 5 TiB single-PUT behavior.** Raising the multipart/object ceiling does not justify breaking existing curl, presigned, or `Core.PutObject` users. Use separate constants for logical object size, single PUT, per-part size, and direct CopyObject source size.
- Preserve the existing **5 TiB direct CopyObject source limit** instead of inheriting the new 50 TB shared constant. UploadPartCopy remains bounded by the 5 GiB part limit; Compose/multipart completion is bounded by the 50 TB logical object limit. Test all three paths independently.
- At CompleteMultipartUpload, calculate size using logical/decoded `ActualSize`, not stored compressed/encrypted `Parts[i].Size`. Reject totals above 50 TB before commit. Quota uses the same logical measure.
- Fiber encoded-body limits permit chunk/signature/trailer overhead; the decoded limit is enforced independently. All arithmetic is int64-safe.
- Review FS/XL offset/range conversion, metacache, healing, replication, compression/encryption, and post-policy checks.
- Use logical `ActualSize` for the direct 5 TiB CopyObject limit, not `srcInfo.Size`; CopyObjectPart quota uses the copied `length`, not the whole source size. POST always enforces the single-request limit and quota, and CompleteMultipartUpload enforces both the 50 TB total and quota before commit with overflow-safe accumulation.
- Align quota/usage scanners and healing with logical-size accounting. Replace size/offset `Atoi`/`int` conversions in peer REST, Fiber and form handling with int64-safe parsing. The server supports only 64-bit release targets; 32-bit overflow tests apply to SDK clients, especially `GetObjectAttributes` decoding, not to the server.
- Fiber `ReadBufferSize` is explicitly configured to match the documented header budget (at least 8 KiB, larger if required by the complete checksum/metadata contract). BodyLimit must cover worst-case signed-chunk framing overhead, or the streaming decoder must enforce a separate encoded cap without rejecting valid 5 TiB signed payloads.
- Use sparse/generated metadata and controlled storage for >5 TiB and 50 TB boundary tests. Do not call arithmetic/sparse evidence a physical 50 TB upload.

### SDK and Console size limits

- Add an SDK object-level limit (default 50 TB) separate from `MaxPartSize * MaxPartsCount`, while keeping the unknown-size 5 TiB memory-estimation default so unknown streams do not produce huge part buffers. Cover automatic multipart, Compose/Copy, and explicit `UploadLimits`.
- Preserve existing public field types where possible. `ObjectAttributesResponse.ObjectSize` and `ObjectAttributePart.Size` remain compatible; XML decoding detects values exceeding the platform `int` range and returns an explicit error instead of overflowing. Document that 32-bit clients cannot represent very large attributes and add 32-bit tests. A future full 32-bit large-object API would require a separate versioned design.
- Console keeps its independent limits: standalone Console defaults to 1 GiB and is configurable up to 5 GiB; its storage client/rename path has a 5 GiB hard ceiling. Server 50 TB support does not change browser/CLI limits.

## 7. Multipart VersionId

Persist the selected object VersionId and initiation timestamp at initiation, including null/suspended semantics. Return the same ID on:

- CreateMultipartUpload response headers;
- UploadPart and UploadPartCopy response headers;
- ListParts response headers;
- AbortMultipartUpload response headers (captured before metadata removal);
- ListMultipartUploads response body per upload.

Add VersionId to `types.MultipartInfo`, `ListPartsInfo`, and returned `PartInfo` as needed. `NewMultipartUpload` returns a structured initiation result containing upload ID, VersionId, and initiation time, rather than requiring a second metadata lookup.

Persist immutable initiation time with nanosecond precision in `s3-upload-identity-v1`. XL in-progress `fi.ModTime` may still advance on each part for quorum selection, but listings and final completion use the immutable initiation time. `putOpts` populates `VersionSuspended`, separates explicit replication MTime from an unset ordinary MTime, and uses RFC3339Nano consistently. Bucket version state and the selected ID/null state are frozen at initiation so later bucket changes cannot alter the six responses.

For versioning-suspended buckets, an older `null` upload that completes after a newer `null` upload is **rejected with `ConditionalRequestConflict` (HTTP 409)** and leaves the newer object and metadata untouched. `XLMetaV2.AddVersion` must not replace a newer `null` entry with an older one and `RenameData` must not delete the newer upload's data. The stale upload is not reported as successfully persisted.

The sibling SDK gets additive, compatibility-preserving initiation/abort result APIs, VersionId fields and response-header parsing for all six surfaces; existing Core string/error signatures are not broken. Its bulk-delete request model also gets an explicit per-item ETag option with wire-contract tests.

Completion preserves the initiation VersionId. Current version ordering uses the initiation `createdDate`: a later-initiated upload becomes current even if an earlier-initiated upload completes last. Replace completion-time overwriting of `fi.ModTime` with the recorded initiation time and test concurrent uploads. Explicit replication/user version selection remains distinct from internally allocated IDs.

## 8. Object Lock event hold (variable retention)

Event hold is a separate, fully enforced feature. It must not ship as XML/header exposure without state semantics.

### 8.0 Mandatory existing Object Lock corrections

The following existing defects are prerequisites, not optional cleanups:

- Fix `isPutRetentionAllowed` so an empty/new-mode retention request plus a bypass header cannot bypass `s3:BypassGovernanceRetention` or `s3:PutObjectRetention`. Authorization uses the existing object's mode and the requested transition; bypass never substitutes for retention permission.
- `checkPutObjectLockAllowed` must enforce `holdPerms` and propagate the legal-hold parse error (`lerr`), not a stale nil error. `isPutActionAllowed` must include event-hold-only headers and inherited defaults rather than checking only mode/date.
- `FilterObjectLockMetadata` performs case-insensitive deletion of all object-lock variants. Lowercase persisted keys cannot leak through GET/HEAD or be unintentionally inherited by copies.
- `Config.ToRetention()` supports event-only defaults without dereferencing nil Days/Years. SDK `GetObjectLockConfig` likewise represents variable/event-only defaults rather than inventing Years.
- `PutObjectMetadata` supports explicit key deletion and replacement. `PutObjectRetentionHandler` performs read/transition/write under the per-version `NewNSLock` with backend `NoLock`, satisfying the atomic high-water requirement.
- `PostPolicyBucketHandler` parses Object Lock form fields, applies defaults and injects the corresponding policy conditions. Deletion paths including `internal/bucket/object_lock.go` enforce event hold and legal hold.
- Retention errors use `api.toAPIError` rather than being flattened to MalformedXML; timestamps use one format; unsupported-topology errors use S3 XML, not JSON.

### 8.1 Models and validation

- Bucket `<DefaultRetention>` permits `Mode + DefaultEventHold`, `Mode + fixed Days|Years`, or both. Each setting independently uses exactly one unit; fixed Days|Years is **not required** for an event-only default. `<DefaultEventHold><Days|Years>` is added. Object `<Retention>` gains `EventHold` and `EventHoldDuration{Days|Years}`.
- Upload/retention headers: `x-amz-object-lock-event-hold: ON|OFF`, `x-amz-object-lock-event-hold-duration-days`, `x-amz-object-lock-event-hold-duration-years`.
- ON requires a retention mode and exactly one positive duration (1–36,500 days or 1–100 years). When an explicit RetainUntilDate is supplied with ON, it must be at least `now + duration` at placement; later dynamic/high-water calculations may extend it. Fixed retention without an event hold keeps the existing future-date validation.
- OFF accepts no new duration. It requires either an active ON hold to release or an explicit fixed retain-until date.
- Any Object Lock request header suppresses inheritance of the entire bucket default; defaults are not merged per field.
- `GetObjectRetention`, `PutObjectRetention`, `GetObject`, `HeadObject`, Object Lock bucket GET/PUT, multipart initiation, and relevant responses round-trip state with authorization.

### 8.2 Dynamic retention state machine

Persist mode, ON/OFF state, duration, optional explicit minimum date, release time, and a high-water computed retain-until date in the versioned **`X-OpenStor-Internal-s3-event-hold-v1`** internal metadata key. It is never emitted directly by `setObjectHeaders`. GET/HEAD computes the effective retain-until date and event-hold response headers only after `s3:GetObjectRetention` authorization, so neither internal high-water state nor a stale static date is exposed.

- While ON, the effective retain-until date is `max(explicit minimum, previous high-water, now + duration)`. Shortening duration cannot move it backwards; increasing it extends the high-water date.
- Under the per-version retention lock, every ON→ON transition first evaluates the **old** configuration and persists its effective date as the high-water mark, then applies the new duration. Reads and enforcement are side-effect-free. OFF→ON clears the stale released high-water state and uses the prior fixed/final date as the new explicit minimum; it requires mode and duration.
- ON→OFF computes the final date as `max(explicit minimum, previous high-water, release time + stored duration)` and stores it as fixed retention. OFF never uses a client-supplied new duration.
- Existing legal hold remains independent. Governance bypass follows the documented governance rules (operations as if unprotected when authorized and explicitly requested); compliance cannot be bypassed. Event hold must not be reduced to a blanket statement that bypass never works.
- Fixed governance/compliance behavior and delete-marker behavior remain unchanged. All deletion and overwrite paths, including bulk deletion and lifecycle expiry, enforce event hold.

### 8.3 Policy and replication

- `s3:object-lock-event-hold` evaluates `ON|OFF`. `s3:object-lock-event-hold-duration-days` evaluates days; years convert as 1 year = 365 days, with no leap-year count.
- PutObjectRetention policy evaluation uses request-supplied values. PutObject, POST Object, CopyObject, and CreateMultipartUpload inherit defaults only when no Object Lock headers are present; in that case the condition keys contain default values.
- Replication carries the small event-hold state through authenticated replication metadata. It must be enabled on both source and destination.
- Releasing on the source replicates release to the destination through a dedicated authenticated replication-retention update, not ordinary CopyObject metadata inheritance. The destination computes its own final date from its replication-release time and stored duration, respecting explicit minimum/high-water semantics. It must not blindly reuse the source timestamp, stale fixed date, or clear the state. Metadata-only replication compares event-hold state explicitly. Final replication metadata updates compare canonical replication-relevant source metadata (event-hold state/floors/release, fixed retention/legal hold, tags, comparable content headers/Expires, checksum/part/upload identity, and other replication metadata) with nanosecond MTime equality and serialize per object version, so a stale task fails/retries rather than marking COMPLETED or overwriting newer state.
- Test creation, inheritance, shortening/extension, release, fixed retention, governance bypass, compliance denial, legal hold, bulk/lifecycle deletion, restart, and replication.

## 9. Replication of checksum and upload state

Current header-based replication cannot carry valid large multipart maps. Use two bounded mechanisms:

1. **Small authoritative state:** algorithm/type, event hold, source VersionId, and source upload identity are carried in authenticated `X-OpenStor-*` replication fields through `PutObjectOptions.Internal`. Ordinary clients cannot set them; destination requires an authenticated replication request and `s3:ReplicateObject`. No `AdvancedCopyOptions` is invented because it does not exist.
   - Phase 0 first changes every advanced SDK replication header from the currently emitted **`X-Minio-Source-*`** to **`X-OpenStor-Source-*`**, matching `internal/xhttp/headers.go`. There are no legacy aliases. Reserved `X-OpenStor-Internal-*` values remain server-side metadata and are never sent as HTTP headers, because the reserved-metadata middleware rejects them.
   - NewMultipartUpload, PutObjectPart and CompleteMultipartUpload enforce the same replication-status/source-header IAM as PutObject. Completion also invokes the appropriate options path so MTime, version state and replication identity are not lost.
2. **Multipart objects with part checksum state:** replicate using the destination multipart API with the original part boundaries:
   - Read each logical source part from the authoritative source version.
   - Upload that part with its independently computed checksum using `UploadPart`; each request has only bounded headers and is verified by the destination.
   - Complete with the standard CompleteMultipartUpload XML containing all part digests. Destination computes/persists the same composite/full-object value from the actual copied logical bytes and selected part boundaries.
   - Preserve source VersionId and original upload identity in the small replication fields. Failure of any part, checksum, metadata, or identity validation leaves replication PENDING/FAILED, never COMPLETED.

This avoids per-part map headers, rereading the final object for CRC combination, and a new sidecar service. Existing objects without checksum state keep the existing single-PUT replication path only while that path remains within the destination limit; multipart objects above 5 TiB also use the bounded multipart path regardless of whether they carry checksum state. Metadata-only replication preserves state or performs the same reconstruction when bytes/part state changed.

SSE-C remains **outside server-side background replication** because the server does not hold the customer key (`pkg/bucket/replication/replication.go` currently rejects it). Do not promise to decrypt and recompute SSE-C parts. Test that exclusion explicitly; SSE-S3/local-encryption replication is covered.

Replication must not hold the source `WriteLock` for an entire remote multipart transfer. Use a stable version/read snapshot for data transfer and a short final lock for replication-status/retention updates. Cancellation/retry and stable-version tests are mandatory. Tests cover part state beyond 8 KiB, the 10,000-part maximum using the evidence strategy in §12.3, and cancellation/retry.

## 10. Cross-repository impact analysis and coordinated work

`openstor-console` is **not a separate repository**; its backend/UI/tests live in `openstor/openstor-cli`.

| Project / artifact | Current evidence | Coordinated decision and tests |
| --- | --- | --- |
| **Server** | Fiber routes, IAM registries, FS/XL storage, replication, healing, locks and metadata all consume the new state. | Implement this design. Test FS, single/distributed Erasure, multi-pool, SSE-S3/SSE-C, replication/ILM, healing, restart, Admin/Console authorization and release assets. |
| **OpenStor SDK** | Ten checksum implementations already exist. Attributes, directory listing and conditional headers exist. `AdvancedCopyOptions` and GetPart do not. Attributes sizes are `int`; automatic/unknown-size limits differ from part-layout capacity. Core initiation/abort signatures cannot expose VersionId today. Advanced replication headers still emit `X-Minio-Source-*`; `applyAutoChecksum` replaces user metadata and lacks optional suffix handling. | Reuse checksum implementations. Add GetPart and VersionId models, additive initiation/abort result APIs, bulk-delete per-item ETag options, event-hold DTO/options, replication internal fields in `AdvancedPutOptions`, object-level 50 TB limit, attributes overflow errors, directory-pagination guard, and examples. Migrate all replication headers to `X-OpenStor-Source-*` without aliases. Preserve user metadata during auto-checksum, accept compatible suffix forms, support event-only lock config, and stop discarding conditional-delete errors. Test all client forms and 32-bit/64-bit behavior. Update server/CLI consumers by module version, without replace/go.work directives. |
| **OpenStor Kits** | `crc64nvme` has amd64/arm64 assembly and generic implementations and is already used by SDK. | Reuse, do not duplicate. Run native/noasm/cgo and architecture tests and preserve attribution. Change only if a defect is found, as a separate versioned task. |
| **OpenStor CLI** | Default clients do not enable `TrailingHeaders`; explicit SDK checksum options require it. Retention commands have no event-hold model. | Preserve default behavior and test explicit checksum clients separately. Add event-hold options/display where retention commands support them. Verify cp/mirror/retention/checksum/conditional-copy behavior and candidate-server integration. Update help and docs. |
| **Console backend and UI** | Completion-time create-only conditions, bounded 16 MiB parts, `DisableContentSha256`, presigned If-Match DELETE. Console defaults to 1 GiB, configurable to 5 GiB; storage client/rename has a 5 GiB ceiling. No Object Lock management page was found in inspected paths. | Preserve completion conditions and default upload behavior. Verify rename/copy/checksum/event-hold errors. Keep independent UI limits and test default/configured values. Leave event-hold management to CLI/API unless backend+API+i18n+JS+browser tests are delivered together; do not show a broken control. Do not invent replication/ILM pages. |
| **Migrator** | Unknown reserved keys fail closed. MinIO internal `crc` is mapped, but it is not a logical S3 checksum. Active multipart uploads are rejected; completed ones are converted. Bucket object-lock XML uses `pkg/migration`. | Never reinterpret bitrot `crc` as S3 checksum. Add validated source/target mappings for supported checksum/upload state, with real-source E2E. For unsupported source event-hold/checksum forms, fail closed and document the rejection; do not drop fields. Update migrator spec/status and website migration guide. Preserve AGPL isolation and use only public `pkg/osxl` / `pkg/migration`. |
| **Website** | Canonical user documentation and navigation for all projects. | Update limits, retention, compatibility, CLI/SDK guidance, migration limitations and `_data/nav.yml`. Document server vs UI limits. Run site build/link/example checks without overwriting unrelated existing edits. |
| **Charts** | `charts/charts/openstor/values.yaml` and templates contain no S3 checksum or Object Lock switch. | **Unchanged with evidence:** no new checksum flag or migration job. Reassess only if storage sizing/limits/upgrade behavior changes; run helm lint/template if affected and record image/Chart.yaml/documentation effects. |
| **Build/release/provenance** | Independent modules and release assets; checksum dependencies currently exist transitively in server. | Make direct requirements explicit, update SBOM/license/provenance, run boundary checks, and verify no soulteary/minio direct dependency and no AGPL code enters Apache repositories. No replace directives or go.work files. |

For every row, record **unchanged with evidence**, **modified with tests**, or **deliberately out of scope with a reason**. “Not inspected” is not a completion state.

## 11. File-level design map

| Area | Main files / packages |
| --- | --- |
| Checksum primitives | new `pkg/s3/checksum/{algorithm.go,reader.go,trailer.go,multipart.go,metadata.go}` and tests |
| Streaming signature | `internal/s3api/streaming-signature-v4.go`, `signature-v4-utils.go`, `auth-handler.go`, focused tests |
| Routes and responses | `internal/xhttp/headers.go`, `internal/s3api/fiber_api_router.go`, `api-response.go`, `api-datatypes.go`, `api-errors.go` |
| Object handlers | `internal/s3api/object-handlers.go`, new `object-checksum-handlers.go`, `object-attributes-handler.go`, `object-part-handler.go` |
| Bucket handlers | `internal/s3api/bucket-handlers.go`, `bucket-listobjects-handlers.go`, new `bucket-directory-handlers.go` |
| Object contracts | `internal/storage/types/{object_interface.go,object_datatypes.go,delete_types.go,readers.go}` |
| FS/XL storage | `internal/storage/fs/fs.go`, `fs-multipart.go`, `fs-metadata.go`; `internal/storage/xl/erasure-multipart.go`, `erasure-object.go`, `erasure-server-pool.go`, metadata adapters |
| Conditional logic | `internal/s3api/object-conditional-{write,match,copy,delete}.go`, `object-write-condition-routes.go` |
| IAM | `pkg/bucket/policy/action.go`, `pkg/iam/policy/action.go`, condition maps, `internal/s3api/bucket-policy.go` |
| Object Lock | `pkg/bucket/object/lock/lock.go`, `internal/s3api/bucket-object-lock.go`, object handlers/tests |
| Replication | `internal/bucket/replication.go`, sibling SDK advanced options and multipart methods |
| E2E | `test/e2e/driver/*`, new AWS Go v2/JS v3/boto3 fixtures, `Dockerfile.e2e`, `run-e2e.sh`, `topology.json` |
| Consumers | sibling `openstor-sdk`, `openstor-cli`, `openstor-kits`, `migrator`, `website`, `charts` |
| Documentation | `AGENTS.md`; `website/content/topics/{limits.md,retention.md,s3-api-compatibility.md,migrator.md}` and navigation |

Keep new handlers and checksum logic in focused domain files rather than enlarging `object-handlers.go` unnecessarily.

## 12. Verification strategy and evidence requirements

Every new feature gets failing-first unit tests, integration tests, and real E2E coverage. No feature is complete based only on compilation.

### 12.1 Unit and integration tests

- Ten algorithms with published vectors, including CRC64NVME and XXH3/128, empty/long/streaming data and base64 validation.
- Correct hash-of-hashes and CRC-linearization vectors, algorithm/type matrix, missing/mixed part checksums, consecutive parts, final-size boundaries, replacement and restart.
- Both trailer forms, final signature chaining, malformed chunks, duplicate/conflicting values, bad base64/signatures, truncation, over-read, trailing garbage, cancellation and encoded overhead.
- Route tuple tests for attributes, directory buckets, `part+partNumber+uploadId`, session, rename and excluded operations. Bare `continuation-token` must exercise ordinary ListBuckets pagination, never directory buckets.
- GetObjectAttributes required `Last-Modified`/version/delete-marker headers, attribute validation, default/clamped pagination, SSE-C and non-root IAM allow/deny.
- Content-MD5-only uploads still receive the default object checksum without being persisted as `x-amz-checksum-md5`; both multipart types require every selected part digest.
- Conditional-delete exact/conflicting duplicates, current delete markers, absent objects, `ETag+VersionId` rejection and original-index responses.
- GetPart in-progress/completed/historical versions, mapping, ranges, NoSuchUpload/NoSuchPart, non-consecutive parts, concurrent replacement/abort/complete, FS/XL and SSE-C rejection.
- Conditional copy/completion/delete, current-state changes before commit, delete markers, wildcard/strong/weak/list validators, per-item policy, duplicate batch keys, replication/lifecycle/lock interactions and unsupported topologies.
- 50 TB arithmetic using logical compressed/encrypted sizes, separate single-PUT/part/object limits, 64-bit and encoded-overhead boundaries.
- VersionId on all six surfaces and initiation-time current-version ordering, plus additive SDK initiation/abort result and bulk-delete ETag wire contracts.
- Event-hold XML/header round trips, event-only/default combinations, explicit-date floor, atomic ON→ON high-water transitions, side-effect-free reads, shortening/release, OFF→ON state carry, governance/compliance/legal hold, policy conversion, deletion and replication.
- Independent 5 TiB single-PUT/direct-copy, 5 GiB part/UploadPartCopy and 50 TB multipart/Compose boundary tests.
- Existing S3 regression and negative rejected-operation suites remain green.

### 12.2 Race and backend coverage

Run affected FS, single-pool XL, static distributed Erasure, multi-pool, Webhook, Replication/ILM, RestoreObject and local SSE suites. Run unfiltered `GOWORK=off go test -race` for every touched package and final build/test/vet/boundary checks. Exercise part replacement during active reads, conditional deletes, complete/abort, event hold, cancellation and restart.

### 12.3 Real-client E2E

Extend the four-node E2E and add FS/single-pool local E2E where a feature is unavailable on distributed erasure:

- **AWS SDK for Go v2**, **AWS SDK for JavaScript v3**, and **boto3/botocore**, current stable versions at implementation time, using default checksum calculation and response validation.
- Each client performs ordinary and multipart upload/download. Collectively cover all ten algorithms, both trailer forms, response validation, listings/attributes, GetPart, condition success/failure, DeleteObjects checksum/ETag, multipart VersionId, and event hold.
- Non-root IAM tests cover each new action. A fixture's presence does not count as execution evidence.
- Include restart persistence and exact negative status/error assertions. Record exact client versions and executed scenarios.
- Replication tests include enough normal 5 MiB parts to exceed 8 KiB of part metadata, using storage that actually fits them. The 10,000-part maximum is exercised in Go integration tests with test-binary-only threshold injection, not a production feature flag. A physical 10,000-part E2E is not claimed on the current 4×1 GiB topology; a larger sparse/capacity topology may be added separately.
- The E2E implementation work includes new AWS Go v2 / JS v3 / boto3 client stages (current image only has Go + AWS SDK v1 Mint), FS and local single-pool Erasure runners, and a two-cluster replication runner. Conditional success paths run on FS/local single-pool; current distributed-erasure and multi-pool 501 behavior is asserted separately rather than being silently enabled.
- Sparse >5 TiB and 50 TB tests are labeled arithmetic/sparse evidence, not physical-capacity evidence.
- Existing Mint/OpenStor SDK tests are regression evidence, not substitutes for current AWS clients.

## 13. Documentation and AGENTS.md rule

`AGENTS.md` now has a **Cross-repository impact analysis** rule requiring inspection of server, CLI/Console, SDK, Kits, migrator, website, charts, producers/consumers, source/destination migration, and module consumers. Every row must be unchanged-with-evidence, modified-with-tests, or deliberately out of scope. It also requires focused unit/integration tests, real E2E, website documentation, and honest not-verified reporting.

Website changes:

- `limits.md`: 50 TB logical object ceiling, exact units/capacity arithmetic, preserved 5 TiB single PUT, 5 GiB parts/10,000 parts, and separate Console limits.
- `retention.md`: event-hold XML/headers, defaults, dynamic retention, OFF/release, policy keys, governance/compliance/legal hold, deletion and replication behavior.
- New `s3-api-compatibility.md`: supported operations, ten algorithms and type matrix, defaults, `GetPart` limitations, `ListDirectoryBuckets` adaptation, conditional operations, multipart VersionId, SSE-S3/SSE-C, and excluded AWS surfaces. Checksum disabling is documented only as a diagnostic workaround, not the required configuration.
- `cli-sdk.md`, `versioning.md`, `replication.md`, `migrator.md`, and `_data/nav.yml` updated where behavior actually changes. No speculative Console pages.
- Use commit-pinned source links for new claims. Documentation lands with implementation, not after a release is claimed.

## 14. Mandatory current-code correction register

The following items are required tasks from the external review, not assumptions to rediscover during implementation:

- **Streaming/commit:** `pkg/hash.Reader` must not truncate the trailer. FS zero-length directory objects are validated. Final metadata is installed after verified EOF and before `fs.json`/`xl.meta`/rename. Fix sticky chunk-reader errors, empty chunk-length parsing, and case/whitespace-insensitive `aws-chunked` removal.
- **Replication:** migrate SDK `X-Minio-Source-*` headers to `X-OpenStor-Source-*` without aliases; do not send reserved internal metadata as HTTP headers. Add replication IAM/options handling to NewMultipartUpload/PutObjectPart/CompleteMultipartUpload. SSE-C background replication remains excluded. Use read snapshots plus short final status locks, canonical metadata snapshots and nanosecond MTime equality, and multipart replication above 5 TiB.
- **Object Lock:** fix retention bypass authorization, legal-hold permission/error propagation, case-insensitive filtering, event-only `ToRetention`, metadata key deletion, per-version retention locking, POST Object support, and typed error/XML/time mapping. Overwrite, version-replacement, and delete retention/legal-hold/event-hold enforcement is evaluated as an authoritative backend mutation precondition under the same destination/object lock used for commit (including bulk prepare+commit and metadata-only transactions), with governance bypass authorization rechecked there.
- **Request-body integrity:** support flexible checksums on all XML configuration endpoints found by `ErrMissingContentMD5`; authenticate/install digest readers before body decoding, especially DeleteObjects.
- **Routes:** reject CreateSession on GET and POST; stream GetPart before ListParts/GetObject and validate malformed requests without fallback; route `//` through rootDispatch; implement actual ListBuckets pagination and separate directory-bucket route alternatives.
- **Copy/delete:** propagate IfMatch through XL sets/pools, populate VersionSuspended, and authorize against destination tags. Apply the internal metadata copy matrix. Unify conditional delete-marker errors at 412 and missing current objects at 404, repair zero-value response indices and missing-as-deleted behavior, and check conditions before transition/version deletion.
- **Multipart identity:** keep quorum ModTime advancing while separately preserving immutable initiation time. Populate VersionSuspended, separate explicit replication MTime from unset MTime, use nanoseconds, and prevent stale `null` completion from replacing/deleting newer data.
- **Existing multipart defects:** correct XL `PutObjectPart` returning `Size: fi.Size` instead of the committed part size, ListObjectParts using physical rather than logical sizes, and the `ReduceWriteQuorumErrs == ErrErasureReadQuorum` dead branch. FS completion must not emit 200 before conditional outcomes are known.
- **Architecture gates:** avoid new package-level mutable `var` (including unregistered error maps/regexps); use const/switch/struct state or explicit allowlist updates. Keep `public-package-contract.json` exact if CLI imports new public packages. Synchronize `mint/run/core/openstor-sdk/go.mod` with the server SDK version and run `check_package_boundaries.py` and `test_dependency_versions.py`.
- **E2E infrastructure:** add the three current AWS client toolchains, FS/local single-pool runners and two-cluster replication runner. Do not claim distributed conditional success on topologies whose capabilities are false.
- **Website/migrator/charts:** update the bilingual nav pairing (untranslated Chinese slug empty), existing limits/retention ambiguities, and migration/source compatibility. Keep `TargetFormatVersion` unchanged unless a separate approved format change is designed; reject unsupported source checksum/event-hold forms. `AnnotationDirective` is not reintroduced by SDK event-hold work. Charts remains unchanged with the values/templates evidence above.

## 15. Delivery phases and approval gates

0. **Additive SDK foundation first:** land and pin the required additive OpenStor SDK revision (result APIs, VersionId models, event hold, replication fields, checksum/attribute/pagination/bulk-delete contracts, and `X-OpenStor-Source-*` migration) before any server phase that imports it. Update `mint/run/core/openstor-sdk/go.mod` to the exact same SDK version and verify CLI public-package contracts. No replace or go.work directives.
1. **Protocol contracts and foundations:** algorithm vectors, streaming parser, metadata contracts, 50 TB arithmetic, IAM registries and route rejection tests.
2. **Checksum write/read path:** PutObject, UploadPart, DeleteObjects, copies, multipart completion, persistence, Get/Head/listings/attributes.
3. **Missing operations and conditions:** GetObjectAttributes, ListDirectoryBuckets, GetPart, conditional copy/completion, conditional DeleteObjects and policy keys.
4. **Versioning and event hold:** multipart VersionId, initiation-time ordering, event-hold state machine and replication.
5. **Coordinated consumers and migration:** CLI/Console/Kits work, module consumers, migrator mappings or explicit fail-closed evidence, and charts/release checks.
6. **Cross-client E2E, website, and final adversarial review:** only after every consumer matrix row has evidence, run final correctness/security/simplicity/test/license review.

Each phase builds and tests successfully before the next. The B-level goal is not complete until checksum read/list/attribute/part and real-client evidence exists. Unsafe encrypted in-progress reads or unproven event-hold/migration semantics return for approval rather than silently narrowing behavior.

## 16. Review focus and changes made after review

Review focus:

- Hash-of-hashes, CRC linearization, algorithm/type support and digest encoding.
- Plaintext vs compressed/encrypted checksum bytes and logical size accounting.
- Final trailer authentication and commit-after-verification.
- New IAM actions and checksum/metadata disclosure.
- Per-part generation locking and upload-to-version identity.
- Conditional checks under the actual destination/delete lock and per-item batch authorization.
- Dynamic event-hold high-water/release behavior and replication.
- Replication beyond the 8 KiB header limit and at 10,000 parts.
- Existing single-PUT/SDK/Console contracts, 32-bit behavior, and honest sparse 50 TB evidence.
- Every cross-repository row having evidence or an explicit rejection.

Changes made in response to independent reviews:

1. Corrected composite checksum to hash the concatenated raw part digests and appended part count; excluded CRC64NVME from COMPOSITE and added the complete type matrix.
2. Added CreateMultipartUpload/CopyObject checksum-algorithm selection, completion-size handling, consecutive-part rules, and pre-commit validation.
3. Added the required attributes/GetPart IAM actions and complete pagination/response contracts.
4. Required `?part`, `x-amz-multipart-upload-status`, `NoSuchPart`, non-consecutive-part rejection, and per-part replacement isolation.
5. Replaced the incorrect event-hold bucket field and static ON/OFF idea with `DefaultEventHold`, dynamic high-water retention, release semantics, and two policy condition keys.
6. Replaced large replication metadata headers with bounded destination multipart recomputation and small authenticated identity fields.
7. Added wildcard/per-item DeleteObjects authorization and original-index result correlation.
8. Corrected directory-bucket XML root and pagination behavior, including the SDK no-progress guard.
9. Documented actual SDK limits, 32-bit overflow behavior, and Console default/configured limits.
10. Preserved the existing 5 TiB single-PUT limit; corrected capacity arithmetic to 53.6870912 TB.
11. Added initiation-time current-version ordering and structured initiation/VersionId plumbing.
12. Specified final signed-trailer authentication, ranged-copy checksum recomputation, default CRC64NVME behavior, and standard listing fields.
13. Required logical `ActualSize` for 50 TB completion/quota and allowed encoded framing overhead separately.
14. Restricted directory-bucket dispatch to `max-directory-buckets`/explicit marker, preserved bare-token ListBuckets pagination, and added the SDK terminal-token guard.
15. Made versioned GetPart permissions explicit and rejected `ETag+VersionId` before mutation instead of risking an unauthorized historical purge.
16. Separated Content-MD5 request validation from persistent additional-checksum selection; required every part digest for both multipart checksum types.
17. Completed GetObjectAttributes headers/validation/pagination and deterministic duplicate/conditional-delete outcomes.
18. Allowed event-only bucket defaults, added the explicit-date floor, and made ON→ON high-water updates atomic and side-effect-free on reads.
19. Preserved independent 5 TiB direct-copy limits and added additive SDK initiation/abort/bulk-delete contracts plus an SDK-first delivery phase.
20. Incorporated the external code-level review: trailer finalization, replication-header migration, existing Object Lock security fixes, flexible XML-body integrity, precise route fallthrough prevention, internal metadata copy rules, suspended-null ordering, architecture/Mint gates, and realistic topology/capacity E2E requirements.
