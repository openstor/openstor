# OpenStor Post-S3-Modernization Quality Refactor Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Reduce structural duplication and oversized orchestration in the post-modernization server without changing S3/Admin/Console behavior, public contracts, persisted formats, or failure handling.

**Architecture:** Execute four independently reviewed phases with operation-local phases and pure domain helpers only where current source proves at least two identical consumers. Keep protocol authentication, authorization, streaming, locks, engine publication, and replication state transitions explicit; consolidate test fixtures only after production changes are accepted.

**Tech Stack:** Go 1.27.5 standard library (`go/ast`, `go/scanner`), Python 3 standard library, existing Go/race tests, `buildscripts` boundary gates, and the existing AWS-client/Console E2E runners.

**Spec:** `../PLAN.md`. Supporting acceptance evidence: `docs/reviews/2026-12-25-openstor-s3-modernization-verification.md`.

## Global Constraints

- English is canonical for code, tests, comments, commits, review records, and this plan. Preserve copyright, provenance, licenses, and all user/unrelated work.
- This is behavior-preserving refactoring: no feature removal, route/wire/status/message change, new accepted/rejected input, metadata-format change, configuration change, compatibility alias, feature flag, or generated-code edit.
- Do not edit generated serializers/stringers or generated tests. Also protect the data-table files `pkg/osxl/types_gen.go`, `pkg/mimedb/db.go`, and `pkg/smart/bindata.go` from manual edits.
- Use `GOWORK=off` for Go commands. Add no dependency, `replace`, `go.work`, runtime service, package-global mutable state, or cross-package test-support library.
- A shared helper requires identical semantics and at least two real consumers; prefer three for test fixtures. Exact-key-first and folded-only metadata lookup are different contracts. PUT/POST/Copy encryption pipelines and conditional/checksum entry points are not interchangeable.
- Existing behavior tests must pass before and after an extraction. A failing new characterization test identifies a separate defect: stop rather than hiding a fix in a refactor. Only new tooling/helper tests may use an explicit expected-RED compile/test step.
- Keep response ownership visible. In handler signatures below, `ok == false` means the phase already wrote the response; do not replace this with a generic error framework. Public handlers retain audit defers and successful reader/compressor/form lifetimes. Every helper that acquires a closeable resource must release it on every `ok == false` path (using an explicit rollback guard or equivalent named-result cleanup); ownership transfers to the public handler only after `ok == true`.
- Keep preliminary and commit-lock authorization, fail-closed metadata validation, normal-EOF checksum finalization, no-mutation behavior, error precedence, response headers/body commitment, event/replication order, and all negative tests unchanged.
- Execute phases serially in separate clean worktrees/branches stacked on the accepted previous phase. Use one coherent implementation commit per task, plus at most one phase-evidence commit; never parallelize writes in one repository. Use `using-git-worktrees` when execution starts.
- Before creating harness evidence, add `**/.omagents/**` to the owned worktree's `.git/info/exclude` (never tracked `.gitignore`). The full glob is required because the repository's `!*/` rule re-includes directories. Verify with `git check-ignore -v` and `git status --short --untracked-files=all`; evidence must not appear in status or commits.
- For each mutation batch, create versioned `.omagents/code-maintenance/findings.json` (`schemaVersion: 1`, `kind: "code-maintenance-findings"`, `mode: "refactor"`) with typed evidence/risk and exact `executionCommands`/`commands`. These are host-harness controls, not repository scripts: use `node "/home/duanhongyi/.pi/agent/npm/node_modules/@omagents/core/skills/_shared/scripts/code_maintenance_runner.js" validate|plan|run-and-record ...`. `behavior: may-change` or `unknown` is manual-only. Obtain explicit approval for `review-required` or external/risky changes.
- The campaign is large: if the deterministic plan sets `campaign.required`, use `/home/duanhongyi/.venvs/omagents/bin/python /home/duanhongyi/.pi/agent/npm/node_modules/@omagents/core/skills/_shared/scripts/loop_engine.py` with one row per task, a reviewed budget of 22 tasks, and serialized `run-and-record`. A failed/self-reported result is not completion; retry only with new evidence. Commit manually only after the trusted result and diff review.
- Numeric reductions are measurements, not quotas. Stop with smaller safe changes when reviewed candidates are exhausted; never delete a check or scenario to approach the historical 8%–20% targets.
- Any command not actually run is **not verified**, never passed. Record exact commits, command outcomes, logs, residual risks, and exclusions in phase/final reports.

## Review Focus

- **Authentication and error precedence:** malformed auth/SSE/condition/checksum input must fail in the current order without metadata, source-error, or upload-state disclosure (Tasks 2–9, 13–15).
- **Stream lifetime and commit:** short reads, bad trailers, cancellation, first-read failure, and no-progress readers must close resources and must not commit bytes/metadata or success headers early (Tasks 2–3, 6–9, 17).
- **Version and persisted identity:** wrong versions, stale suspended-null completion, logical markers, malformed state, and replication identity must fail closed without selecting or replacing another version (Tasks 3, 6–12, 15–17).
- **Locks and replication:** Object Lock preconditions, FS publication/crash windows, XL quorum/replacement, stable replication snapshots, and final status locks must retain their exact scope (Tasks 2–12, 16–17).
- **Scenario and generated-code preservation:** duplicate requests, unnamed table rows, skips, multi-value headers, generated files, and platform-specific cases must remain explicitly mapped and unmodified (Tasks 1, 18–22).

## Current Baseline and Execution Gates

Planning-time source inspection at `31ce920355d044cfea7a83374696a918bfe61df1` found modernization product commit `1c898b6` in `main` and final review approval in the supporting record. The prescribed `.worktrees/s3-api-modernization/.../progress.md` no longer exists. Before Task 1, the owner must explicitly accept the final verification record plus merged ancestry as replacement integration evidence; otherwise do not start any implementation work. A separate clean execution worktree is mandatory even if the planning worktree is dirty.

The source outline's `682` non-test / `428` test files and `127,044` / `107,413` effective lines are historical. A standard-library AST/scanner probe at `31ce920` found:

| Metric | Static measurement at `31ce920` |
| --- | ---: |
| Non-test Go files / raw / effective lines | 698 / 172,872 / 130,981 |
| Handwritten non-test effective lines | 122,269 |
| Test Go files / raw / effective lines | 436 / 129,920 / 107,917 |
| Non-test functions / average / maximum span | 5,652 / 21.46 / 683 |
| Scoped test effective lines (`s3api`, FS, XL, multipart) | 64,615 |

These are static measurements, not test results. Rebaseline at the actual execution commit. Historical absolute targets (`112k–117k` production, `87k–96k` tests, 10% overall) are non-binding because the safe surveyed candidates do not support them.

### Main debt disposition

| Function from `../PLAN.md` | Disposition |
| --- | --- |
| `Handler.CopyObjectHandler` | Split in Task 3. |
| `Handler.DeleteMultipleObjectsHandler` | Split in Task 5. |
| `Handler.PostPolicyBucketHandler` | Split in Task 4. |
| `Sys.ReplicateObject` | Split in Task 17. |
| `Handler.PutObjectHandler` | Split in Task 2. |
| `FSObjects.CompleteMultipartUpload` | Tasks 11–12 remove only proven shared validation/metadata duplication. Keep the FS stale-null, ledger, lock, precondition, and publication transaction in one engine-specific function; record its final span/branch count and the no-split rationale in the Phase 2 report rather than forcing a state-machine abstraction. |
| `Handler.GetPartHandler` | Split in Task 9. |
| `Handler.CompleteMultipartUploadHandler` | Split in Task 8. |
| `Handler.GetObjectHandler` | Deliberate no-op: already below the roughly 300-line threshold (271 raw lines at planning time); keep its replication proxy, conditional callbacks, and stream ownership intact. Reassess only if the execution baseline exceeds the threshold. |
| `Handler.CopyObjectPartHandler` | Split in Task 7. |
| `Handler.PutObjectPartHandler` | Split in Task 6. |

### Canonical phase gate G1–G6

Run G1–G6 before and after every phase; reuse a single JSON-producing test run for scenario evidence where applicable. Save logs and exit statuses in the phase evidence directory.

```bash
# G1: formatting, whitespace, build, and full vet differential.
gofmt -l .
git diff --check
GOWORK=off go build ./...
GOWORK=off go vet ./...

# G2: vet everything except the independently reproduced pre-existing argon2 assembly diagnostics.
GOWORK=off go vet $(GOWORK=off go list ./... | rg -v '^github.com/openstor/openstor/pkg/argon2$')

# G3: required touched-package normal suite.
GOWORK=off go test ./internal/s3api ./internal/storage/fs ./internal/storage/xl ./internal/storage/multipart ./internal/bucket ./internal/storage/types ./pkg/s3/checksum ./pkg/bucket/object/lock -count=1

# G4: required touched-package race suite.
CGO_ENABLED=1 GOWORK=off go test -race ./internal/s3api ./internal/storage/fs ./internal/storage/xl ./internal/storage/multipart ./internal/bucket ./internal/storage/types ./pkg/s3/checksum ./pkg/bucket/object/lock -count=1

# G5: architecture, dependency, generated-code, and diff review.
PYTHONDONTWRITEBYTECODE=1 python3 buildscripts/check_package_boundaries.py --mode target --cli-root /home/duanhongyi/Sources/openstor/openstor-cli
PYTHONDONTWRITEBYTECODE=1 python3 buildscripts/test_dependency_versions.py
git diff --name-only
```

G1 `gofmt -l` must be empty. Full `go vet ./...` may retain only the four `pkg/argon2/blamka_amd64.s` diagnostics independently reproduced at the baseline; it must otherwise be reported as failed, not passed. G2 must pass. G3/G4/G5 must pass. G5 must contain no generated/protected file, dependency manifest, or unrelated edit. Task 1's protected manifest includes every `*_gen.go`, `*_gen_test.go`, `*_string.go`, `pkg/mimedb/db.go`, and `pkg/smart/bindata.go`; compare `git diff --name-only` and `git status --porcelain` against that complete manifest, not only `make check-gen`'s narrower grep. Run `GOWORK=off make check-gen` only in the owned clean worktree when pinned `msgp` and `stringer` are present; otherwise record it as not verified. Metrics comparison under Task 1 is G6.

### File structure

- `buildscripts/refactor_metrics.go` and its Python tests: deterministic snapshots/deltas only.
- The operation-specific `internal/s3api` files listed in Tasks 2–9 and focused helper files: one operation or one stable parser/metadata concern each; no generic write framework.
- `internal/storage/multipart/{read,metadata}.go`: pure shared multipart validation; FS/XL files retain locks, disk representation, quorum, and publication.
- `internal/bucket/replication.go`: private replication orchestration phases; `replication-modern.go` retains canonical validation and destination comparison.
- Same-package `_test.go` helpers: fixture reuse without new production or cross-package test dependencies.
- `docs/reviews/2026-12-27-openstor-post-s3-quality-refactor-{baseline,phase-1,phase-2,phase-3,phase-4,verification}.md`: executed evidence, not anticipated passes.

---

## Phase 0 — Freeze evidence and measurement

### Task 1: Establish trigger evidence, metrics, and protected-file baseline

**Files:**
- Create: `buildscripts/refactor_metrics.go`
- Create: `buildscripts/tests/test_refactor_metrics.py`
- Create: `docs/reviews/2026-12-27-openstor-post-s3-quality-refactor-baseline.md`

**Interfaces:**
- Produces: `snapshot --root <dir> --output <json>` and `compare --before <json> --after <json> --output <json>`; schema-versioned totals, generated/handwritten splits, per-package deltas, function spans, and branch counts.
- Definitions: effective lines contain a non-comment `go/scanner` token; generated uses `ast.IsGenerated`; functions are `ast.FuncDecl`; branches count `if`, loops, `case`/communication clauses, and switches (with `&&`/`||` recorded separately).

- [ ] **Step 1: Verify execution eligibility.** Require an owned clean worktree, `git merge-base --is-ancestor 1c898b6 HEAD`, accepted Tasks 16–20/integration evidence, and explicit owner acceptance of the replacement trigger evidence. Add `**/.omagents/**` to that worktree's `.git/info/exclude` and confirm `git status --short --untracked-files=all` stays clean before/after an evidence probe. Record missing prescribed `progress.md`; never fabricate it.
- [ ] **Step 2: Write failing metric fixtures.** Cover comments, raw/interpreted strings, unterminated final lines, generated files, tests, methods, function literals, nested directories, build tags, deterministic ordering, and compare-schema rejection. Run `PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s buildscripts/tests -p 'test_refactor_metrics.py' -v` and confirm FAIL because the command is absent.
- [ ] **Step 3: Implement the standard-library-only command.** Add `//go:build ignore` so its `main` does not conflict with `checkmutablestate.go` during `go build ./...`; run it only by explicit file path. Walk all GOOS-independent `.go` files while excluding `.git`, `.worktrees`, `.superpowers`, `.omagents`, and `vendor`; emit path-normalized sorted JSON. Exclude only evidence directories, never product/test roots.
- [ ] **Step 4: Verify and freeze baseline.** Rerun the Step 2 Python command and require PASS, then run `GOWORK=off go run ./buildscripts/refactor_metrics.go snapshot --root . --output /tmp/openstor-refactor-before.json`. Record the generated/protected-file manifest, full baseline gate outcomes, and current raw/effective/function metrics.
- [ ] **Step 5: Commit.** `git add buildscripts/refactor_metrics.go buildscripts/tests/test_refactor_metrics.py docs/reviews/2026-12-27-openstor-post-s3-quality-refactor-baseline.md && git commit -m "test: add reproducible refactor baseline metrics"`

---

## Phase 1 — Split `internal/s3api` orchestrators

### Task 2: Split PutObject and share only identical write preflight checks

**Files:**
- Create: `internal/s3api/object-put-handler.go`, `internal/s3api/object-write-preflight.go`
- Modify: `internal/s3api/object-handlers.go`, `internal/s3api/bucket-handlers.go`
- Test: existing Put/Copy/POST checksum, conditional, Object Lock, trailer, SSE, and replication tests

**Interfaces:**
- Produces private `putObjectState` with `request *http.Request` holding the rebound request from `withObjectLockDefaultConditions`; every later auth/lock phase uses `state.request`, never the public handler's original `r`. `commitPutObject` returns nothing and every other phase returns `ok`:

```go
func (api *Handler) preparePutObject(ctx context.Context, w http.ResponseWriter, r *http.Request, objectAPI types.ObjectLayer) (*putObjectState, bool)
func (api *Handler) authenticatePutObject(ctx context.Context, w http.ResponseWriter, state *putObjectState, objectAPI types.ObjectLayer) bool
func (api *Handler) buildPutObjectReader(ctx context.Context, w http.ResponseWriter, state *putObjectState, objectAPI types.ObjectLayer) bool
func (api *Handler) preparePutObjectOptions(ctx context.Context, w http.ResponseWriter, state *putObjectState, objectAPI types.ObjectLayer) bool
func (api *Handler) encryptPutObjectReader(ctx context.Context, w http.ResponseWriter, state *putObjectState, objectAPI types.ObjectLayer) bool
func (api *Handler) commitPutObject(ctx context.Context, w http.ResponseWriter, state *putObjectState, objectAPI types.ObjectLayer)
```

- Produces `validateObjectWriteLayer(r *http.Request, objectAPI types.ObjectLayer) APIErrorCode` and `(*Handler).applyBucketDefaultSSE(bucket string, h http.Header)`, consumed by Put, Copy, and POST after their existing SSE gates.

- [ ] **Step 1: Run the current focused Put/Copy/POST tests and record PASS before editing.** Include `TestAPIPutObject.*`, `TestPutObjectChecksum.*`, `TestObjectChecksumWrite.*`, `TestIfMatchReview.*`, `TestObjectLockTOCTOU.*`, `TestAPICopyObjectHandler`, and `TestPostPolicy.*`.
- [ ] **Step 2: Move PutObject unchanged into operation-local phases.** Store the rebound request in `state.request` before any later auth; preserve metadata replication IAM before ordinary auth, deferred tag-aware If-Match auth, signature verification, checksum-before-options order, compression/encryption differences, normal-EOF finalization, and success event order. Apply the global rollback-close rule to partially built readers/compressors. Verify `TestPutObjectRetentionDefaultsAndEventOnlyAuthorization` in both modes.
- [ ] **Step 3: Apply only the two proven helpers.** Nil layer precedes unsupported encryption; default SSE is injected only after successful config lookup, without SSE-C, and before option construction. Do not merge reader pipelines.
- [ ] **Step 4: Verify focused normal/race and structure.** Use `-run '^(TestAPIPutObject.*|TestPutObjectChecksum.*|TestObjectChecksumWrite.*|TestIfMatchReview.*|TestObjectLockTOCTOU.*|TestAPICopyObjectHandler|TestPostPolicy.*)$'` for `internal/s3api`, normally and with `-race`. Public Put must be below 300 lines and all closers must remain handler-owned.
- [ ] **Step 5: Run the trusted refactor checks and commit.** `refactor: split put object orchestration` with only Task 2 files.

### Task 3: Split CopyObject without flattening source/destination semantics

**Files:**
- Create: `internal/s3api/object-copy-handler.go`, `internal/s3api/object-metadata.go`, `internal/s3api/object-metadata_test.go`
- Modify: `internal/s3api/object-handlers.go`, `internal/s3api/object-copy-metadata.go`, `internal/s3api/bucket-object-lock.go`, `internal/s3api/object-api-options.go`

**Interfaces:**
- Produces private `copyObjectState` with `request *http.Request` for the rebound destination request and `sourceAuthBase *http.Request` for the pre-rebind source-auth request; every later phase uses those fields rather than the original `r`:

```go
func (api *Handler) prepareCopyObject(ctx context.Context, w http.ResponseWriter, r *http.Request, objectAPI types.ObjectLayer) (*copyObjectState, bool)
func (api *Handler) openCopyObjectSource(ctx context.Context, w http.ResponseWriter, state *copyObjectState, objectAPI types.ObjectLayer) bool
func (api *Handler) buildCopyObjectReader(ctx context.Context, w http.ResponseWriter, state *copyObjectState, objectAPI types.ObjectLayer) bool
func (api *Handler) finalizeCopyObjectMetadata(ctx context.Context, w http.ResponseWriter, state *copyObjectState, objectAPI types.ObjectLayer) bool
func (api *Handler) commitCopyObject(ctx context.Context, w http.ResponseWriter, state *copyObjectState, objectAPI types.ObjectLayer)
```

- Moves `deleteMetadataFold(metadata map[string]string, key string)` unchanged to the focused metadata file; replaces only identical delete-all-case-variant loops. Folded lookup semantics remain untouched.

- [ ] **Step 1: Run focused Copy characterization.** Include `TestCopyConditional.*`, `TestCopyChecksum.*`, `TestCopyMetadataMatrix`, `TestSelfCopy.*`, `TestCopyDestinationObjectLock.*`, `TestReplicationCopyObject.*`, and `TestObjectLockTOCTOU.*` normally and with `-race`.
- [ ] **Step 2: Extract prepare/open/build/finalize/commit phases.** Preserve `sourceAuthBase` separately from the rebound destination `request`; keep source auth before source errors, self-copy `NoLock` versus cross-copy `ReadLock`, logical-size checks before checksum planning, source/target lock preconditions, replica deletion patches, and late `ErrInvalidCopyDest` precedence. Apply the global rollback-close rule after opening the source and verify `TestEventHoldSelfCopyDefaultPolicyConditions` in both modes.
- [ ] **Step 3: Deduplicate only deletion of every metadata case variant.** Add direct characterization for duplicate canonical/alternate-case keys before changing lock/replication loops; do not unify `copyMetadataValue` with folded-only helpers here.
- [ ] **Step 4: Verify normal/race, no-commit/no-leak behavior, and generated-file diff.** Preserve metadata-only checksum draining, fresh cross-copy identity, response XML/header casing, and source-reader/compressor ownership.
- [ ] **Step 5: Commit.** `refactor: split copy object orchestration` with only Task 3 files.

### Task 4: Split PostPolicy form, authorization, write, and response phases

**Files:**
- Create: `internal/s3api/bucket-post-policy.go`
- Modify: `internal/s3api/bucket-handlers.go`

**Interfaces:**
- Produces private `postPolicyState` with `request *http.Request` updated only after supported Object Lock form fields are copied into its headers and default conditions are installed; all later phases use `state.request`:

```go
func (api *Handler) parsePostPolicyRequest(ctx context.Context, w http.ResponseWriter, r *http.Request, objectAPI types.ObjectLayer) (*postPolicyState, bool)
func (api *Handler) authorizePostPolicyRequest(ctx context.Context, w http.ResponseWriter, state *postPolicyState) bool
func (api *Handler) resolvePostPolicyObjectLock(ctx context.Context, w http.ResponseWriter, state *postPolicyState, objectAPI types.ObjectLayer) bool
func (api *Handler) buildPostPolicyWrite(ctx context.Context, w http.ResponseWriter, state *postPolicyState, objectAPI types.ObjectLayer) bool
func (api *Handler) commitPostPolicy(ctx context.Context, w http.ResponseWriter, state *postPolicyState, objectAPI types.ObjectLayer)
```

- [ ] **Step 1: Run `TestPostPolicy.*`, `TestEventHoldPost.*`, `TestPostPolicyObjectSize.*`, and POST SSE/replication tests before editing.**
- [ ] **Step 2: Extract the five phases.** Preserve form/file cleanup with rollback on every parse failure, two SSE gates, form-to-header Object Lock propagation before `state.request` is rebound, POST-specific credentials/claims, decoded size/quota, headers-only `putOpts` error, and redirect/201/200/204 behavior. Verify `TestEventHoldPostInheritanceAndFields` in both modes.
- [ ] **Step 3: Verify normal/race with `-run '^(TestPostPolicy.*|TestEventHoldPost.*|TestSSEGateRejectsPost.*|TestReplicationMutation.*)$'`.** Confirm no generic PUT pipeline or POST replication scheduling was introduced.
- [ ] **Step 4: Commit.** `refactor: split post policy orchestration` with only Task 4 files.

### Task 5: Split DeleteMultipleObjects while preserving batch authorization

**Files:**
- Create: `internal/s3api/bucket-delete-objects.go`
- Modify: `internal/s3api/bucket-handlers.go`

**Interfaces:**
- Produces private `deleteObjectsRequest`, `deleteObjectsPlan`, `deleteObjectsResult`, and these exact boundaries:

```go
func (api *Handler) decodeDeleteObjectsRequest(ctx context.Context, w http.ResponseWriter, r *http.Request, objectAPI types.ObjectLayer) (*deleteObjectsRequest, bool)
func (api *Handler) prepareDeleteObjectsBatch(ctx context.Context, w http.ResponseWriter, r *http.Request, req *deleteObjectsRequest, objectAPI types.ObjectLayer) (*deleteObjectsPlan, bool)
func (api *Handler) executeDeleteObjectsBatch(ctx context.Context, r *http.Request, req *deleteObjectsRequest, plan *deleteObjectsPlan, objectAPI types.ObjectLayer) *deleteObjectsResult
func (api *Handler) writeDeleteObjectsResult(ctx context.Context, w http.ResponseWriter, r *http.Request, req *deleteObjectsRequest, plan *deleteObjectsPlan, result *deleteObjectsResult, objectAPI types.ObjectLayer)
```

- [ ] **Step 1: Run batch-delete characterization before editing.** Include configuration checksum auth-before-XML, conditional duplicate/version cases, late IAM/replication/retention denial, multi-pool abort, Quiet, and index mapping.
- [ ] **Step 2: Extract decode/prepare/execute/publish phases.** Finish all item authorization before any backend mutation; preserve whole-request credential errors versus per-item errors, backend index mapping, Object Lock callbacks, and duplicate projection.
- [ ] **Step 3: Verify normal/race with `-run '^(TestAPIDeleteMultipleObjectsHandler|TestConfigurationChecksumDeleteObjects.*|TestDeleteObjects.*|TestModernActionsDeleteMultiple.*|TestObjectLockTOCTOUMultiPoolBulkDelete)$'`.** Confirm response-before-events and no new transactional-atomicity claim.
- [ ] **Step 4: Commit.** `refactor: split batch delete orchestration` with only Task 5 files.

### Task 6: Split PutObjectPart and introduce the exact shared part-query parser

**Files:**
- Create: `internal/s3api/object-part-query.go`, `internal/s3api/object-part-query_test.go`, `internal/s3api/object-part-write.go`
- Modify: `internal/s3api/object-handlers.go`

**Interfaces:**
- Produces `type uploadPartQuery struct { uploadID string; partNumber int }` and `parseUploadPartQuery(url.Values) (uploadPartQuery, APIErrorCode)`.
- Produces private `putObjectPartRequest`/`putObjectPartPrepared` and these exact phases. Do not require non-empty upload ID locally; backend lookup retains that outcome.

```go
func (api *Handler) parsePutObjectPartRequest(ctx context.Context, w http.ResponseWriter, r *http.Request) (putObjectPartRequest, bool)
func (api *Handler) authorizePutObjectPartRequest(ctx context.Context, w http.ResponseWriter, r *http.Request, req *putObjectPartRequest) bool
func (api *Handler) preparePutObjectPart(ctx context.Context, w http.ResponseWriter, r *http.Request, objectAPI types.ObjectLayer, req putObjectPartRequest) (putObjectPartPrepared, bool)
func (api *Handler) executePutObjectPart(ctx context.Context, w http.ResponseWriter, r *http.Request, objectAPI types.ObjectLayer, prepared putObjectPartPrepared)
```

- [ ] **Step 1: Add failing parser tests.** Cover parse/zero → `ErrInvalidPart`, above maximum → `ErrInvalidMaxParts`, empty upload ID pass-through, and GetPart non-reuse. Confirm FAIL before the helper exists.
- [ ] **Step 2: Implement the parser and move PutObjectPart phases.** Preserve size-before-part parsing, auth/signature/quota order, upload lookup before checksum selection, multipart finalization, and operation-specific compression/encryption. Apply the global rollback-close rule to every partially prepared reader/compressor.
- [ ] **Step 3: Verify normal/race with `-run '^(TestParseUploadPartQuery|TestAPIPutObjectPartHandler.*|TestUploadPartChecksum.*|TestObjectChecksumWrite.*|TestTrailerMultipart.*|TestMultipartVersionFrozen.*)$'`.**
- [ ] **Step 4: Commit.** `refactor: split upload part orchestration` with only Task 6 files.

### Task 7: Split CopyObjectPart using Task 6's parser

**Files:**
- Create: `internal/s3api/object-copy-part.go`
- Modify: `internal/s3api/object-handlers.go`

**Interfaces:**
- Consumes `parseUploadPartQuery` unchanged.
- Produces private `copyObjectPartRequest`, `copyObjectPartSource`, `copyObjectPartPrepared`, and these exact phases; no shared Put/Copy reader pipeline.

```go
func (api *Handler) authorizeCopyObjectPartDestination(ctx context.Context, w http.ResponseWriter, r *http.Request) (bucket, object string, ok bool)
func (api *Handler) parseCopyObjectPartRequest(ctx context.Context, w http.ResponseWriter, r *http.Request, destinationBucket, destinationObject string) (copyObjectPartRequest, bool)
func (api *Handler) openCopyObjectPartSource(ctx context.Context, w http.ResponseWriter, r *http.Request, objectAPI types.ObjectLayer, req copyObjectPartRequest) (copyObjectPartSource, bool)
func (api *Handler) prepareCopyObjectPart(ctx context.Context, w http.ResponseWriter, r *http.Request, objectAPI types.ObjectLayer, req copyObjectPartRequest, source copyObjectPartSource) (copyObjectPartPrepared, bool)
func (api *Handler) executeCopyObjectPart(ctx context.Context, w http.ResponseWriter, r *http.Request, objectAPI types.ObjectLayer, prepared copyObjectPartPrepared)
```

- [ ] **Step 1: Run CopyPart range/auth/checksum characterization before editing.**
- [ ] **Step 2: Extract phases without changing order.** Destination auth precedes source/part parsing; source auth/decrypt/preconditions/range-error order, logical range/quota before destination upload lookup, and compression/encryption differences remain exact. Apply the global rollback-close rule to source readers and compressors on every failed preparation.
- [ ] **Step 3: Verify normal/race with `-run '^(TestAPICopyObjectPartHandler.*|TestMultipartReviewUploadPartCopy.*|TestCopyPartArbitraryRange.*|TestObjectSizePartCopy.*|TestMultipartVersionResponseSurfaces|TestAPISignedHeaderCopyIsolation)$'`.**
- [ ] **Step 4: Commit.** `refactor: split copy object part orchestration` with only Task 7 files.

### Task 8: Split CompleteMultipartUpload and centralize identity/version matching

**Files:**
- Create: `internal/s3api/object-complete-multipart.go`, `internal/s3api/object-identity_test.go`
- Modify: `internal/s3api/object-handlers.go`, `internal/s3api/object-copy-handler.go`, `internal/s3api/object-api-options.go`, `internal/s3api/object-replication-retention.go`

**Interfaces:**
- Produces `completeMultipartUploadRequest` and these exact phases; move `whiteSpaceWriter`/`sendWhiteSpace` with the handler.

```go
func (api *Handler) authorizeCompleteMultipartUpload(ctx context.Context, w http.ResponseWriter, r *http.Request, objectAPI types.ObjectLayer, bucket, object string) (replicationSourceState, bool)
func (api *Handler) parseCompleteMultipartUpload(ctx context.Context, w http.ResponseWriter, r *http.Request) (uploadID string, parts []types.CompletePart, ok bool)
func (api *Handler) prepareCompleteMultipartUpload(ctx context.Context, w http.ResponseWriter, r *http.Request, objectAPI types.ObjectLayer, bucket, object, uploadID string, requested []types.CompletePart, state replicationSourceState) (completeMultipartUploadRequest, bool)
func (api *Handler) executeCompleteMultipartUpload(ctx context.Context, w http.ResponseWriter, r *http.Request, objectAPI types.ObjectLayer, req completeMultipartUploadRequest)
func (api *Handler) writeCompleteMultipartError(ctx context.Context, w http.ResponseWriter, headerWritten bool, err APIError, reqURL *url.URL)
```

- Produces `uploadIdentityMatchesVersion(identity checksum.UploadIdentity, versionID string) bool`, exactly `identity.VersionID == versionID && identity.NullVersion == (versionID == types.NullVersionID)`.

- [ ] **Step 1: Add direct predicate tests and run current completion/retention characterization.** Include stale-null, wrong-version, malformed/duplicate XML, conditional auth, heartbeat/error, and post-storage corrupt-final-metadata cases.
- [ ] **Step 2: Extract the phases and predicate.** Consume the predicate in options, retention, and the Task 3 copy handler's authenticated source-identity check. Preserve path/ObjectAPI order, conditional auth before body validation, stored ETag restoration, late checksum/lock checks, heartbeat/XML declaration state, Retry-After selection, and post-success replication/event order.
- [ ] **Step 3: Verify normal/race with `-run '^(TestUploadIdentityMatchesVersion|TestAPICompleteMultipartHandler|TestMultipartVersion.*|TestMultipartReview.*|TestSuspendedNull.*|TestIfMatch.*|TestReplicationRetention.*|TestReplicationIdentityVersionBinding.*)$'`.**
- [ ] **Step 4: Commit.** `refactor: split multipart completion orchestration` with only Task 8 files.

### Task 9: Split GetPart response streaming and reuse checksum logical-size validation

**Files:**
- Modify: `internal/s3api/object-part-handler.go`, `internal/s3api/api-headers.go`, `internal/s3api/object-attributes-handler.go`
- Test: `internal/s3api/api-headers_test.go` plus existing GetPart, listing/checksum-read, and ObjectAttributes corruption/auth/pagination tests

**Interfaces:**
- Produces private `getPartRequest`/`getPartState` and these exact phases; the public handler retains `GetObjectPart` error precedence and outer reader close.

```go
func (s3 *Handler) parseGetPartRequest(ctx context.Context, w http.ResponseWriter, r *http.Request) (getPartRequest, bool)
func (s3 *Handler) installGetPartCallbacks(ctx context.Context, w http.ResponseWriter, r *http.Request, objectAPI types.ObjectLayer, req *getPartRequest, state *getPartState)
func (s3 *Handler) buildGetPartResponseHeaders(ctx context.Context, w http.ResponseWriter, r *http.Request, objectAPI types.ObjectLayer, req getPartRequest, state *getPartState, objInfo types.ObjectInfo) (http.Header, bool)
func (s3 *Handler) streamGetPart(ctx context.Context, w http.ResponseWriter, r *http.Request, gr *types.GetObjectReader, headers http.Header, rs *types.HTTPRangeSpec)
```

- Produces `validateChecksumStateLogicalSize(state checksum.PartState, logicalSize int64) error`; reject negative logical size, negative part sizes, `part.Size > logicalSize-total`, and a final total different from `logicalSize`. Compose existing sequence/digest validation only in listing/attributes paths, never add total-size equality to GetPart.

- [ ] **Step 1: Run GetPart/ObjectAttributes characterization before editing.** Include unknown-upload auth equivalence, wrong versions, SSE-C/SSE-S3, lifecycle, zero-length EOF, first-read/no-progress/cancellation, logical markers, and malformed state.
- [ ] **Step 2: Extract GetPart phases and the pure size helper.** Preserve identity-dependent callbacks, header capture, 32 KiB first-read preflight, 64 no-progress limit, 200/206 commitment, and post-commit log-only failures.
- [ ] **Step 3: Verify normal/race with `-run '^(TestValidateChecksumStateLogicalSize|TestGetPart.*|TestGetObjectAttributes.*|TestListChecksum.*|TestChecksumRead.*)$'`, then inspect lock/resource diffs.**
- [ ] **Step 4: Run G1–G6 and review the complete diff, then commit `refactor: split get part streaming`.** Record the resulting implementation HEAD in the Phase 1 report, including every scoped public handler's span/branch count; none may remain above roughly 300 lines without an explicit reviewed justification. Commit that report with `docs: record quality refactor phase one evidence`; do not start Phase 2 until review accepts the phase.

---

## Phase 2 — Consolidate FS/XL multipart pure validation

### Task 10: Extract completed-part resolution with injected logical geometry

**Files:**
- Modify: `internal/storage/multipart/read.go`, `internal/storage/fs/fs-get-part.go`, `internal/storage/xl/erasure-get-part.go`
- Create: `internal/storage/multipart/read_test.go`

**Interfaces:**
- Produces `type LogicalPartGeometryFunc func(checksum.PartChecksum) types.ObjectPartInfo`.
- Produces `ResolveCompletedPart(state checksum.PartState, metadata map[string]string, physicalParts []types.ObjectPartInfo, bucket, object, uploadID string, partNumber int, logicalGeometry LogicalPartGeometryFunc) (types.ObjectPartInfo, checksum.PartChecksum, int64, error)`.
- In logical-marker mode, a nil geometry callback returns `types.InvalidArgument{Bucket: bucket, Object: object, Err: errors.New("logical part geometry is required")}` instead of panicking. The helper performs no final selected-`ActualSize` check: XL retains that check before `PartObjectInfoForRead`/`CheckPrecondFn`, while FS retains it after its precondition callback and `rwPool.Open`, preserving their different error/resource precedence.

- [ ] **Step 1: Add failing shared tests for physical/logical selection, marker mismatch, nil geometry, non-consecutive state, missing part, size/offset errors, and exact error types.**
- [ ] **Step 2: Implement the pure helper and replace only the duplicated FS/XL resolution blocks.** Callers capture `base` and supply non-nil FS runtime or XL crypto geometry; no crypto/FS import, lock, range, reader, candidate discovery, or late size check enters the helper. Keep the existing FS post-`rwPool.Open` check even though physical mode is already validated; strict hook/error precedence takes priority over deleting those lines.
- [ ] **Step 3: Verify shared/FS/XL normal and race suites, including `TestGetPart.*`, logical-marker, wrong-version, historical-restart, replacement, and lock-release tests.** Preserve marker mismatch as `InvalidPart` and never fall back to physical parts.
- [ ] **Step 4: Commit.** `refactor: share completed multipart part resolution` with only Task 10 files.

### Task 11: Extract completion metadata assembly

**Files:**
- Modify: `internal/storage/multipart/metadata.go`, `internal/storage/fs/fs-multipart.go`, `internal/storage/xl/erasure-multipart.go`
- Create: `internal/storage/multipart/metadata_test.go`

**Interfaces:**
- Produces `ApplyCompletionMetadata(metadata, updates map[string]string, actualSize int64, calculatedETag string) map[string]string`.
- Semantics: call `MergeCompletionMetadata`; prefer non-empty update ETag, then existing ETag, then calculated ETag; always write decimal reserved actual-size; perform no validation or publication.

- [ ] **Step 1: Add failing tests for nil maps, allowlist rejection, empty values, case replacement, ETag precedence, and actual-size overwrite.**
- [ ] **Step 2: Implement and replace only post-checksum-update blocks.** FS retains pre-overlay `ledgerIdentity` and initiation-time rewriting; XL retains `fi.Size`/`fi.ModTime`, quorum, and precondition positions.
- [ ] **Step 3: Verify normal/race completion tests, including stale-null, legacy, replication ETag, completion crash, finalization, replacement atomicity, and 10,000-part boundaries.**
- [ ] **Step 4: Commit.** `refactor: share multipart completion metadata assembly` with only Task 11 files.

### Task 12: Extract overflow-safe logical-size accumulation

**Files:**
- Modify: `internal/storage/multipart/metadata.go`, `internal/storage/multipart/metadata_test.go`
- Modify: `internal/storage/fs/fs-multipart.go`, `internal/storage/xl/erasure-multipart.go`

**Interfaces:**
- Produces `AddLogicalPartSize(total, partSize int64) (int64, error)`: callers guarantee an already validated non-negative `total`; reject negative part size or `partSize > types.MaxMultipartObjectSize-total` with `types.ErrDataTooLarge`; otherwise return the sum.

- [ ] **Step 1: Add failing boundary tests for negative, zero, exact 50 TB, 50 TB plus one, and overflow prevention.**
- [ ] **Step 2: Implement and replace only arithmetic.** Do not combine minimum-part-size checks; FS and XL intentionally validate size versus minimum size in different orders.
- [ ] **Step 3: Verify FS/XL normal/race and direct S3 completion callers, then run G1–G6 and commit `refactor: share multipart logical size accounting`.** Stop if a broader completion/publication abstraction would be needed for additional savings.
- [ ] **Step 4: Write the Phase 2 report against that implementation HEAD and commit `docs: record quality refactor phase two evidence`.** Include the FS completion no-split rationale and actual metrics; do not prewrite evidence against an uncommitted tree.

---

## Phase 3 — Conservative mappings, parsers, and replication orchestration

### Task 13: Characterize and table-drive only exact error translation

**Files:**
- Modify: `internal/s3api/api-errors.go`
- Create: `internal/s3api/api-errors_mapping_test.go`

**Interfaces:**
- Keeps `(*Handler).toAPIErrorCode(context.Context, error) APIErrorCode` and all public/wire behavior unchanged.
- Uses a function-local fixed-size array `[...]struct { err error; code APIErrorCode }` in existing order with `==` for sentinel rows only. Keep the exact dynamic-type switch explicit and zero-allocation; never add a package-level table, `map[error]...`, `map[reflect.Type]...`, `errors.Is`, `errors.As`, or assignability matching.

- [ ] **Step 1: Add exhaustive characterization before conversion.** Cover every selected sentinel/type, grouped cases, pointer event errors, wrapped sentinels remaining internal, non-comparable errors, nil/canceled/deadline contexts, Content-Length scan outcomes, unknown logging, `NotImplemented` messages, conditional conflict, and `ToAPIErrWithErr` fallback.
- [ ] **Step 2: Run characterization against the old switch and require PASS.** A failure is a separate behavior defect, not a refactor test update.
- [ ] **Step 3: Convert only sentinel rows.** Keep cancellation, the complete dynamic-type switch, unknown Content-Length scanning/logging, `toAPIError` refinements, and `packageErrorCodes` explicit. Do not modify `architecture-ledger.json` or introduce per-call reflection/map allocation.
- [ ] **Step 4: Verify normal/race with `-run '^(TestAPIErrCode|TestToErrIsNil|TestErrAccessDeniedReplicationHeaderTranslatesTo403|TestAPIErrorCodeMappingPrecedence|TestAPIErrorResponsePrecedenceAndMessages)$'`.**
- [ ] **Step 5: Commit.** `refactor: make exact API error mappings declarative` with only Task 13 files.

### Task 14: Reuse header tokenization and simplify pure ObjectAttributes mappings

**Files:**
- Modify: `internal/s3api/object-attributes-handler.go`
- Modify only if ownership requires it: `internal/s3api/object-checksum-handlers.go`, `internal/s3api/object-api-options.go`
- Test: `internal/s3api/object-attributes_test.go`, `internal/s3api/object-attributes-pagination_test.go`

**Interfaces:**
- Reuses existing comma-split/trim tokenization plus folded presence while preserving absent/present-empty and empty tokens.
- Keeps the five-case, case-sensitive selection `switch` (no per-call map and no package `var`); reuses `checksum.Algorithm.String()` with an explicit empty/invalid guard. Pagination and top-level conditional/checksum parsers stay explicit.

- [ ] **Step 1: Add direct mapping tests for all five tokens, duplicates/empty/unknown tokens, all algorithms, and invalid/no callback.** Run existing header/pagination characterization first.
- [ ] **Step 2: Implement only the pure substitutions.** Do not case-fold selection tokens, discard empty tokens, reject unknown checksum headers differently, or merge conditional parsers.
- [ ] **Step 3: Verify normal/race with `-run '^(TestGetObjectAttributes.*|TestObjectChecksumWrite.*|TestConfigurationChecksumEndpoints|TestCopyChecksumSelection.*|TestObjectAttributesSelectionMapping|TestSetObjectAttributesChecksumValueAlgorithms)$'`.**
- [ ] **Step 4: Commit.** `refactor: consolidate object attribute parsing primitives` with only Task 14 files.

### Task 15: Share only exactly matching metadata lookup behavior

**Files:**
- Modify: `internal/storage/types/meta_helpers.go`, `internal/storage/multipart/read.go`
- Create: `internal/storage/types/meta_helpers_test.go`
- Modify production callers: `internal/s3api/object-copy-metadata.go`, `internal/s3api/object-api-options.go`, `internal/s3api/object-part-handler.go`, `internal/s3api/object-attributes-handler.go`, `internal/s3api/api-headers.go`, `internal/bucket/replication-modern.go`
- Modify direct test callers: `internal/s3api/getpart-completed-modes_test.go`, `internal/s3api/getpart-multipool_test.go`, `internal/s3api/object-attributes-self-copy-routing-matrix_test.go`, `internal/s3api/object-attributes-self-copy-suspended-explicit_test.go`, `internal/s3api/object-attributes-self-copy-transitioned_test.go`, `internal/s3api/object-attributes-self-copy-versioning_test.go`, `internal/s3api/object-checksum-read_test.go`, `internal/s3api/object-copy-checksum-marker_test.go`, `internal/s3api/replication-retention_test.go`, `internal/s3api/replication-round1-fixes_test.go`, `internal/s3api/replication-round2-fixes_test.go`, `internal/s3api/replication-round3-fixes_test.go`

**Interfaces:**
- Produces an exported, nil-safe exact-key-first `types.MetadataValueFold(map[string]string, string) string` for the identical algorithms in `s3api`, `internal/bucket`, and storage multipart; update all production/direct-test call sites mechanically rather than adding compatibility delegations. Storage multipart retains its domain API `MetadataValue`, implemented through this primitive, while `findMetadataKey` remains for callers that need the actual key.
- Keeps no-fast-path `lookupReplicationMetadata` distinct; `replicationStatusFromMetadata` may delegate only to that same-mode helper.

- [ ] **Step 1: Add failing tests for nil/missing, exact priority, arbitrary case variants, and canonical-plus-alternate duplicate maps.** Characterize no-fast-path behavior separately.
- [ ] **Step 2: Implement and migrate only exact-first consumers.** Do not merge Object Lock, storage multipart, destination metadata, `CaseInsensitiveMap`, or exact-first/no-fast-path variants. Do not delete unrelated one-line functions under this refactor plan.
- [ ] **Step 3: Verify normal/race for `internal/storage/types`, `internal/bucket`, and focused S3 replication/checksum/GetPart tests; run the public-package boundary check.**
- [ ] **Step 4: Commit.** `refactor: share exact-first metadata lookup` with only Task 15 files.

### Task 16: Extract only event-hold duration scalar parsing

**Files:**
- Modify: `pkg/bucket/object/lock/event_hold.go`, `pkg/bucket/object/lock/event_hold_test.go`

**Interfaces:**
- Produces `parseEventHoldDurationScalar(values []string) (uint64, error)`: require exactly one value, trim it, parse unsigned base-10 64-bit, and return `ErrInvalidEventHold` on shape/parse failure. Callers assign the returned value to days or years and preserve days-before-years parsing after state/shape validation.

- [ ] **Step 1: Add direct invalid/overflow/duplicate/comma/zero/bound tests and run all existing event-hold transition/malformed-state tests before editing.**
- [ ] **Step 2: Extract the scalar parser only.** Do not alter strict JSON, retention floors, high-water marks, transitions, raw folded headers, or public signatures.
- [ ] **Step 3: Verify `pkg/bucket/object/lock` normal/race and focused S3 event-hold tests; run migrator contract tests later in the final consumer gate without changing its pin.**
- [ ] **Step 4: Commit.** `refactor: deduplicate event hold duration parsing` with only Task 16 files.

### Task 17: Split ReplicateObject without changing snapshot, lock, or retry semantics

**Files:**
- Modify: `internal/bucket/replication.go`
- Test: existing `internal/bucket/replication-*_test.go` and replication S3 integration tests

**Interfaces:**
- Produces private `objectReplicationExecution` containing only the current operation's config/destination/client/action, target/bandwidth settings, destination stat info, source snapshot/plan, and reader state, and these exact boundaries:

```go
func (s *Sys) prepareObjectReplication(ctx context.Context, ri types.ReplicateObjectInfo, objectAPI types.ObjectLayer) (*objectReplicationExecution, bool)
func (s *Sys) executeObjectReplication(ctx context.Context, execution *objectReplicationExecution, objectAPI types.ObjectLayer) (replication.StatusType, bool)
func (s *Sys) replicateFullObject(ctx context.Context, execution *objectReplicationExecution, objectAPI types.ObjectLayer) (replication.StatusType, bool)
func (s *Sys) replicateMultipartObject(ctx context.Context, execution *objectReplicationExecution) replication.StatusType
func (s *Sys) replicateSingleObject(ctx context.Context, execution *objectReplicationExecution) replication.StatusType
func (s *Sys) replicateMetadataObject(ctx context.Context, execution *objectReplicationExecution) replication.StatusType
func (s *Sys) publishObjectReplicationResult(ctx context.Context, ri types.ReplicateObjectInfo, execution *objectReplicationExecution, objectAPI types.ObjectLayer, status replication.StatusType)
```

- The public method retains serialization acquire/release and calls `publishObjectReplicationResult` only when the execute result is true. The execute/full `bool` covers both the `replicateNone` already-`Completed` return and every `replicateAll` `ObjectReplicationNotTracked` early return (target lookup, source open, fresh plan, event-hold config, and PUT options): those paths perform no status write, stats increment, second event, or retry. Helpers mutate only this operation's execution state.
- Keeps `buildReplicationPlan`, `verifyReplicatedDestination`, `replicationSnapshotMatches`, checksum switch accessors, and `updateReplicationMetadataLocked` authoritative and explicit.

- [ ] **Step 1: Run replication characterization before editing.** Cover full/multipart/metadata-only/none, >5 TiB sparse plans, SSE-C exclusion, invalid logical markers, event-hold release, cancellation/retry, failed abort, stable snapshot, nanosecond mtime, and final-lock replacement.
- [ ] **Step 2: Extract prepare/execute/publish phases, then split full transfer.** Preserve authoritative reread, per-version serialization, read-lock selection, exactly-once source close, multipart abort attempts, destination checksum/identity verification, and failure requeue count.
- [ ] **Step 3: Verify `internal/bucket` normal/race unfiltered and focused S3 replication normal/race.** Compare events, target call sequences, lock acquisition, source closure, and final statuses; no transfer/validation table rewrite is allowed.
- [ ] **Step 4: Run G1–G6 and commit the reviewed code.** `git commit -m "refactor: split object replication orchestration"` with only Task 17 implementation/test files; do not build an E2E identity from uncommitted edits.
- [ ] **Step 5: Build from the new Phase 3 HEAD and run the two-cluster replication container command in Task 22 Step 2.** Then write and commit the Phase 3 report with `docs: record quality refactor phase three evidence`; stop Phase 4 if replication behavior/evidence changes or required E2E infrastructure is unavailable.

---

## Phase 4 — Same-package test fixture consolidation

### Task 18: Add scenario comparison and consolidate pure reader/request wrappers

**Files:**
- Create: `buildscripts/compare_test_scenarios.py`, `buildscripts/tests/test_compare_test_scenarios.py`
- Modify: `internal/s3api/object-if-match-backend_test.go`, `internal/s3api/object-conditional-match_test.go`, `internal/s3api/object-attributes_test.go`, `internal/s3api/object-checksum-read_test.go`, `internal/s3api/list-checksum_test.go`, `internal/s3api/test-utils_test.go`
- Create evidence only: `.omagents/code-maintenance/phase-4-scenario-ledger.json`

**Interfaces:**
- Produces `python3 buildscripts/compare_test_scenarios.py compare --before <jsonl> --after <jsonl> --ledger <json> --output <json>` for `go test -json` `run` plus terminal `pass`/`skip`/`fail` identities and explicit old→new semantic row mappings; missing/disappearing skips are findings.
- Reuses `mustGetPutObjReader` for `ifMatchBackendReader` and `ifMatchBackendContents` for `conditionalMatchStored`; moves `checksumReadRequest(t *testing.T, method, target string, credentials auth.Credentials, headers http.Header) *http.Request` unchanged to `test-utils_test.go` for identical zero-body wrappers.

- [ ] **Step 1: Write failing comparator fixtures.** Cover dynamic subtests, skips, missing terminal events, renamed rows, unnamed semantic rows, and duplicate identities. Run `PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s buildscripts/tests -p 'test_compare_test_scenarios.py' -v` and confirm FAIL, then implement with Python standard library only and rerun the same command for PASS.
- [ ] **Step 2: Capture before JSON and inventory only files being edited.** Use these JSON variants of G3/G4 instead of their plain-output forms; redirection preserves the `go test` exit status, which must also be recorded:

```bash
GOWORK=off go test -json ./internal/s3api ./internal/storage/fs ./internal/storage/xl ./internal/storage/multipart ./internal/bucket ./internal/storage/types ./pkg/s3/checksum ./pkg/bucket/object/lock -count=1 > /tmp/openstor-refactor-phase4-before.jsonl
CGO_ENABLED=1 GOWORK=off go test -race -json ./internal/s3api ./internal/storage/fs ./internal/storage/xl ./internal/storage/multipart ./internal/bucket ./internal/storage/types ./pkg/s3/checksum ./pkg/bucket/object/lock -count=1 > /tmp/openstor-refactor-phase4-before-race.jsonl
```

Give unnamed rows stable semantic IDs containing backend, signature, checksum, version/lock/replication state, fault/ordering, expected error, and assertions. After edits, rerun the same commands into `phase4-after*.jsonl` instead of running duplicate plain-output G3/G4 suites. Tasks 19–21 must preserve a comparison chain: each task captures a fresh after snapshot and uses the previous task's accepted after snapshot as its new before, so a later fixture change cannot mask an earlier lost row.
- [ ] **Step 3: Consolidate only exact wrappers.** Preserve multi-value `Header.Add`, anonymous behavior, intentional hash mismatches, payload/key diagnostics, and fresh readers per call; do not change test assertions.
- [ ] **Step 4: Run focused then unfiltered `internal/s3api` normal/race JSON tests and compare scenarios/metrics.** Run the comparator separately for normal and race evidence, and rerun the Step 1 unit command:

```bash
python3 buildscripts/compare_test_scenarios.py compare --before /tmp/openstor-refactor-phase4-before.jsonl --after /tmp/openstor-refactor-phase4-after.jsonl --ledger .omagents/code-maintenance/phase-4-scenario-ledger.json --output /tmp/openstor-refactor-phase4-scenario-delta.json
python3 buildscripts/compare_test_scenarios.py compare --before /tmp/openstor-refactor-phase4-before-race.jsonl --after /tmp/openstor-refactor-phase4-after-race.jsonl --ledger .omagents/code-maintenance/phase-4-scenario-ledger.json --output /tmp/openstor-refactor-phase4-scenario-race-delta.json
```

No test may disappear without an explicit equivalent mapping.
- [ ] **Step 5: Commit.** `test: consolidate s3 request and reader fixtures` with only Task 18 files.

### Task 19: Consolidate only identical first-match response-header readers

**Files:**
- Modify: `internal/s3api/object-attributes_test.go`, `internal/s3api/object-handlers-lifecycle-header_test.go`, `internal/s3api/console-version-test-helpers_test.go`, `internal/s3api/test-utils_test.go`

**Interfaces:**
- Produces `testResponseHeaderValues(http.Header, string) string` for exactly the three consumers that return on the first case-insensitive key regardless of slice length: `objectAttributesHeaderValue`, `lifecycleResponseHeader`, and `consoleVersionHeaderValue`. It returns `strings.Join(values, ",")`, including an immediate `""` for an empty slice.
- Keep `getPartWireHeader` and `checksumReadHeader` separate because they skip empty slices; keep first-non-empty `conditionalMatchResponseHeader` separate.

- [ ] **Step 1: Add characterization for noncanonical `ETag`, absent, `[]string{}`, `[]string{""}`, and multiple values.** Pin first-match/empty-slice behavior before migration and do not add the two skip-empty readers to this helper.
- [ ] **Step 2: Migrate only the three first-match consumers and update the semantic ledger.** Preserve negative header-leak assertions and literal wire casing; do not change the two skip-empty readers.
- [ ] **Step 3: Run affected tests and unfiltered `internal/s3api` normal/race; compare scenarios and net effective lines.**
- [ ] **Step 4: Commit.** `test: share response header fixture semantics` with only Task 19 files.

### Task 20: Consolidate success-only object seeding

**Files:**
- Modify: `internal/s3api/test-utils_test.go`, `internal/s3api/object-size-modernization_test.go`, `internal/s3api/precondition_leak_security_test.go`, `internal/s3api/object-lock-security_test.go`, `internal/s3api/object-lock-toctou_test.go`, `internal/s3api/object-write-condition-routes_test.go`, `internal/s3api/object-api-putobject_test.go`, `internal/s3api/object-attributes_test.go`

**Interfaces:**
- Produces `putTestObjectSuccess(t testing.TB, obj types.ObjectLayer, bucket, key string, payload []byte, opts types.ObjectOptions) types.ObjectInfo`; it uses `mustGetPutObjReader`, requires success, and does not mutate `opts`.

- [ ] **Step 1: Migrate `putSizeTestObject`, `putTaggedObject`, and the first direct seed in `object-lock-toctou_test.go` (currently line 368) as a review slice.** Preserve explicit contexts, versioning detection, metadata, negative writes, and custom hash readers outside the helper.
- [ ] **Step 2: Review and migrate only remaining exact matches.** Do not infer options or convert error-path tests into success-only fixtures.
- [ ] **Step 3: Run affected tests and unfiltered `internal/s3api` normal/race; compare scenarios, goroutine cleanup, and CI duration.**
- [ ] **Step 4: Commit.** `test: consolidate successful object seed fixtures` with only approved Task 20 files.

### Task 21: Consolidate initiate-plus-first-part setup only

**Files:**
- Modify: `internal/s3api/test-utils_test.go`, `internal/s3api/object-if-match-backend_test.go`, `internal/s3api/object-conditional-match_test.go`, `internal/s3api/object-conditional-write_test.go`, `internal/s3api/if_match_review_protocol_test.go`

**Interfaces:**
- Produces `initiateMultipartWithFirstPart(t testing.TB, obj types.ObjectLayer, bucket, object string, payload []byte) (types.MultipartInitiation, types.PartInfo)` for empty-options initiation and part 1 through `mustGetMultipartPutObjReader`; completion, retries, races, aborts, and extra parts remain in each test.

- [ ] **Step 1: Add the helper and migrate exactly six flows without changing completion inputs or synchronization:** the three current blocks at `object-if-match-backend_test.go:131`, `:166`, and `:211`, plus `object-conditional-match_test.go:431`, `object-conditional-write_test.go:108`, and `if_match_review_protocol_test.go:40`. Revalidate these source positions at execution time rather than editing by line number alone.
- [ ] **Step 2: Run affected tests and unfiltered `internal/s3api` normal/race JSON; compare every semantic row and assertion.**
- [ ] **Step 3: Run G1–G6 and commit `test: consolidate multipart initiation fixtures`.** Do not merge FS/XL test helpers through a new package.
- [ ] **Step 4: Write the Phase 4 report against that implementation HEAD and commit `docs: record quality refactor phase four evidence`.** Include scoped/repository net deltas and the complete scenario comparison chain. Record FS/XL/multipart and other touched-package test suites as reviewed no-ops where existing package-local helpers are already reused and remaining similar code encodes distinct FS metadata surgery, XL quorum, replication, or fail-closed semantics; do not manufacture consolidation for those packages. Stop regardless of whether the historical 8%–20% aspiration was reached, and do not prewrite evidence against an uncommitted tree.

---

## Final acceptance

### Task 22: Run full, real-client, consumer, and adversarial gates

**Files:**
- Modify only defects found by review, with separate behavior-fix approval; no refactor commit may hide them.
- Create: `docs/reviews/2026-12-27-openstor-post-s3-quality-refactor-verification.md`

- [ ] **Step 1: Run final repository gates at the exact integrated commit.**

```bash
GOWORK=off go build ./...
GOWORK=off go test -timeout 50m ./... -count=1
GOWORK=off bash buildscripts/race.sh --shard=main
GOWORK=off bash buildscripts/race.sh --shard=multipart
PYTHONDONTWRITEBYTECODE=1 python3 buildscripts/check_package_boundaries.py --mode target --cli-root /home/duanhongyi/Sources/openstor/openstor-cli
PYTHONDONTWRITEBYTECODE=1 python3 buildscripts/test_dependency_versions.py
if command -v msgp >/dev/null 2>&1 && command -v stringer >/dev/null 2>&1; then
  GOWORK=off make check-gen
else
  printf 'make check-gen: not verified (pinned msgp/stringer unavailable)\n'
fi
git diff --check
```

Also rerun G1–G6 and compare Task 1 baseline/final metrics. Report full vet/default-boundary failures accurately; only freshly reproduced baseline-identical argon2 diagnostics may be classified as pre-existing.

- [ ] **Step 2: Build the pinned E2E toolchain and run real S3/replication E2E.** Obtain explicit approval for container-network downloads and the later privileged loop-mount run. Use the execution worktree as the build context so binary and source identities match:

```bash
E2E_IMAGE="openstor-refactor-e2e:$(git rev-parse --short=12 HEAD)"
E2E_EVIDENCE="/tmp/openstor-refactor-e2e-$(git rev-parse --short=12 HEAD)"
mkdir -p "$E2E_EVIDENCE"/{local,replication,distributed}
docker build -f Dockerfile.e2e --build-arg OPENSTOR_BUILD_COMMIT="$(git rev-parse HEAD)" -t "$E2E_IMAGE" .
docker run --rm --entrypoint /opt/openstor-e2e/test/e2e/run-local-matrix.sh -e E2E_WORK_DIR=/work -v "$E2E_EVIDENCE/local:/work" "$E2E_IMAGE"
docker run --rm --entrypoint /opt/openstor-e2e/test/e2e/run-replication.sh -e E2E_WORK_DIR=/work -v "$E2E_EVIDENCE/replication:/work" "$E2E_IMAGE"
docker run --rm --privileged -e E2E_WORK_DIR=/work -v "$E2E_EVIDENCE/distributed:/work" "$E2E_IMAGE"
```

The image supplies `OPENSTOR_BIN`, `E2E_DRIVER_BIN`, Go v2/JS v3/boto3 runners, pinned dependencies, and `/mint`; do not substitute bare host scripts when those prerequisites are absent. Require local matrix and replication to pass. Require FS, single-pool Erasure, static distributed/multi-pool behavior, default AWS checksum clients, conditional/negative flows, GetPart/completion, event hold, local SSE, restart, replication fault/retry, and no wrong-version mutation. Save client versions/topologies/logs. If Docker is unavailable, local matrix/replication are not verified and final acceptance stops; if privileged loop-mount/Mint is unavailable, distributed E2E is explicitly not verified and full acceptance is not claimed.

- [ ] **Step 3: Run Console and consumer evidence.** Build binaries from the actual worktrees and invoke the script in the CLI repository, not the server repository:

```bash
CONSOLE_EVIDENCE="/tmp/openstor-refactor-console-$(git rev-parse --short=12 HEAD)"
mkdir -p "$CONSOLE_EVIDENCE"
GOWORK=off go build -trimpath -o "$CONSOLE_EVIDENCE/openstor" .
(cd /home/duanhongyi/Sources/openstor/openstor-cli && GOWORK=off go build -mod=readonly -trimpath -o "$CONSOLE_EVIDENCE/openstor-cli" .)
(cd /home/duanhongyi/Sources/openstor/openstor-cli && GOWORK=off go build -mod=readonly -trimpath -o "$CONSOLE_EVIDENCE/openstor-console" ./cmd/openstor-console)
for profile in writes features version-copy; do
  python3 /home/duanhongyi/Sources/openstor/openstor-cli/buildscripts/test-console-integration.py \
    --cli "$CONSOLE_EVIDENCE/openstor-cli" --console "$CONSOLE_EVIDENCE/openstor-console" \
    --server "$CONSOLE_EVIDENCE/openstor" --server-source "$(git rev-parse HEAD)" \
    --output "$CONSOLE_EVIDENCE/$profile.json" --scenarios single-http,single-tls "--$profile"
done
```

The three separate profiles avoid the known shared-bucket combined-all-flags collision; `git rev-parse HEAD` runs in the server execution worktree. Then run:

```bash
(cd /home/duanhongyi/Sources/openstor/openstor-sdk && GOWORK=off go test ./... -count=1 && GOWORK=off go test -race ./... -count=1)
(cd /home/duanhongyi/Sources/openstor/migrator && GOWORK=off go test ./... -count=1 && GOWORK=off go test -race ./... -count=1 && bash scripts/check-boundary.sh)
```

Verify kits, website, and charts unchanged with dependency/diff evidence. No sibling pin or source change is part of this plan.

- [ ] **Step 4: Record cross-repository and artifact dispositions.** Server is modified with tests; CLI/Console and SDK are unchanged with runtime evidence; kits is unchanged with no primitive/dependency diff; migrator is unchanged with public-contract test evidence; website/charts are unchanged because no behavior/configuration/deployment/documentation contract changed. Release assets, SBOM, NOTICE, CREDITS, provenance, and sibling module pins are deliberately unchanged because no dependency, generated artifact, license, or release workflow changes; no publication is authorized. Any wire, metadata, error, capability, dependency, generated, or license difference invalidates the corresponding disposition and stops completion.

- [ ] **Step 5: Request independent correctness/security, architecture/simplification, and evidence/licensing review.** Close every Critical/Important finding before acceptance; classify residual Minor items and all not-verified scenarios explicitly. Review actual diffs, test/scenario ledgers, metrics, E2E identities, and cross-repository evidence rather than file counts alone.

- [ ] **Step 6: Write and commit the final report.** `docs: record post S3 quality refactor verification` with exact commits, actual outcomes, net raw/effective/package/function deltas, scenario mappings, remaining complexity, and an architectural conclusion explaining why the result is simpler—not merely smaller.

## Execution handoff

Use subagent-driven development for independent task implementation/review, but serialize every mutation and phase integration. The recommended order is Tasks 1→22 with no skipping; Tasks 18–21 may omit only a candidate whose current-source evidence no longer shows exact semantics and sufficient consumers, and the omission must be recorded as a reviewed no-op rather than silently expanding scope.
