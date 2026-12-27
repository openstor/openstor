# OpenStor S3 API Modernization — Final Verification Evidence

Date: 2026-12-27

Status: final verification record for the approved S3 API modernization design and implementation plan. All independent correctness/security, architecture/simplification, and evidence/documentation/licensing reviews are approved with only non-blocking Minor notes recorded below. This document records only tests and scenarios that were actually executed; every unexecuted scenario is listed under "Explicitly not verified".

Specification: `docs/specs/2026-12-25-openstor-s3-api-modernization-design.md`
Plan: `docs/plans/2026-12-25-openstor-s3-api-modernization.md`

## 1. Exact product-code commits and verification history

| Repository | Final product-code commit | Disposition |
| --- | --- | --- |
| `openstor/openstor` (worktree `s3-api-modernization`) | `1c898b6f429001be8fb1e6ca7cc60263eda171a7` | Modified with implementation and tests; clean tracked product-code worktree |
| `openstor/openstor-sdk` (worktree `s3-api-modernization`) | `85061b937f7f08281a7e9473b0f54136264ae651` | Modified with implementation and tests; clean worktree |
| `openstor/openstor-cli` | `c6327ca9273bd988b2d680f3cc67b0fd9ca41ffd` | Modified with CLI/Console implementation and tests; clean worktree |
| `openstor/openstor-kits` | `f70cb31a2c36be2c911dcc4b679bf485f2b0a48a` | Unchanged with executed gate evidence; clean worktree |
| `openstor/migrator` | `2dae04441cfd46f6a80af7f921584359962fe3cf` | Modified with converter tests and documentation; clean worktree |
| `openstor/website` | `8f3e5e877dcfb4f0fa6ef7b392dff8c537583c84` | Modified with documentation and documentation tests/checks; clean worktree |
| `openstor/charts` | `7cbeac5f5e4dffc819ecb27df93fb57c4c65d99b` | Unchanged with Helm gate evidence; clean worktree |

For `openstor/openstor`, `1c898b6f429001be8fb1e6ca7cc60263eda171a7` is the final product-code commit, **not** the repository HEAD of this verification record. The verification evidence was committed at `404fdbf24d0a3ff2deac634db01d41eb9e493e56` (`test: record S3 modernization verification evidence`), and the documentation correction commit containing this version of the document is the current server repository HEAD. Those two later commits change only the verification document; server product code remains identical to `1c898b6`.

All Go commands used `GOWORK=off`. No `replace` directive and no `go.work` exists in any reviewed Go repository. Product worktrees are clean except ignored evidence directories and pre-existing ignored E2E artifacts.

### Commits used for E2E and acceptance execution

These are intentionally separate from the final product-code commit table above:

- Server `643c283fffc1b6d56cafcbc7bbee08b825192f1e` was the clean server binary revision used for the Task 20 final local-client matrix, two-cluster replication, and available Console acceptance profiles. Those runs were **not rerun at final product-code commit `1c898b6`**; the later server commits `7de3eed` through `1c898b6` are server-side review fixes validated by focused tests and the final server gate matrix below.
- Server `5b90eb2282ea97ffac70853ba03df839a5617cd2` was the clean server revision used for the historical Task 19 four-node distributed E2E/Mint run and the generated 10,000-part boundary evidence. Those runs were **not rerun at final product-code commit `1c898b6`**.

### Pinned real AWS client versions

| Client | Executed version evidence |
| --- | --- |
| AWS SDK Go v2 | `go1.27.5`; `aws-sdk-go-v2 v1.51.2`; `service/s3 v1.119.3`; `config v1.34.3`; `credentials v1.22.3`; `feature/s3/manager v1.23.42` |
| AWS SDK JavaScript v3 | `node v26.15.0`; `@aws-sdk/client-s3@3.1197.0` |
| boto3 / botocore | host `python 3.13.12`; `boto3@1.45.8`; `botocore@1.45.8` |

All three clients ran with current default checksum calculation/validation behavior (`WHEN_SUPPORTED`) enabled, not disabled.

## 2. Executed server gates at final product-code commit `1c898b6`

Evidence root: `.superpowers/sdd/2026-12-25-openstor-s3-api-modernization/task-20-evidence/final-fix-server/` and the SDD gate report.

| Gate | Result | Evidence / notes |
| --- | --- | --- |
| `gofmt -l .` | **PASS** | `final-quick-gates.log` is non-empty because it records gate markers and `gofmt_exit=0`; the gofmt file list is clean |
| `git diff --check` | **PASS** | `final-quick-gates.log`: `diff_check_exit=0` |
| `GOWORK=off go build ./...` | **PASS** | `final-quick-gates.log`: `build_exit=0` |
| `GOWORK=off go vet ./...` | **FAIL (pre-existing only)** | `final-quick-gates.log` recorded at `1c898b6` reports `vet_exit=1` on four `pkg/argon2/blamka_amd64.s` amd64 assembly diagnostics (`invalid offset a+24(FP)` and `frame pointer is clobbered`); the current post-`404fdbf` rerun `final-vet-current.log`/`final-vet-current.exit` confirms `vet_exit=1` with the same four diagnostics. Reproduced identically at baseline `aba7308`; the earlier `final-argon2-baseline-diff.log` records an empty `pkg/argon2` diff from baseline. The pre-`1c898b6` `final-vet.log`/`final-vet-exit.log` were produced at `f62002e` and are not cited as final product-code evidence. Not a modernization regression, and not reported as passing. |
| `GOWORK=off go test -short ./... -count=1` | **PASS** | `final-short-all.log`: all packages passed (`internal/s3api 196.650s`); the log contains no exit-code marker |
| Exact 11-package unfiltered race matrix (`pkg/s3/checksum`, `pkg/hash`, `pkg/bucket/object/lock`, `pkg/bucket/policy`, `pkg/iam/policy`, `internal/s3api`, `internal/storage/types`, `internal/storage/fs`, `internal/storage/xl`, `internal/storage/xlmeta`, `internal/bucket`) | **PASS** | `final-race-matrix.log`: all 11 packages passed (`internal/s3api 530.756s`, XL `28.524s`, FS `15.167s`); the log contains no exit-code marker |
| `python3 buildscripts/check_package_boundaries.py --mode target --cli-root /home/duanhongyi/Sources/openstor/openstor-cli` | **PASS** | `final-boundary-target.log` (target-boundary evidence at final product-code commit `1c898b6`): 88 project packages, 0 boundary violations, 186 mutable vars / 0 unexpected, 0 public-contract errors, 0 CLI errors; `boundary check passed in mode target` |
| Default boundary command | **FAIL only for pre-existing baseline mismatch and CLI checkout path** | Current post-`404fdbf` exact default-command evidence `final-boundary-default-current.log`/`final-boundary-default-current.exit`: `boundary_exit=1`; boundary graph 88 project packages, 0 violations (0 baseline-allowed, 0 unexpected); 372 mutable vars / 1 service locator / 184 pre-existing unexpected mutable state; 0 public-contract errors; and exact `cli-gate: CLI checkout not found or missing go.mod: /home/duanhongyi/Sources/openstor/openstor/.worktrees/openstor-cli` (CLI contract gate: 1 errors). No new boundary or mutable-state violations remain. The earlier `final-boundary-default.log` was an explicit-`--cli-root` run from the pre-`1c898b6` `f62002e` pass and is not cited as final product-code evidence. |
| `python3 buildscripts/test_dependency_versions.py` | **PASS** | `final-dependency-versions.log`: 14/14 tests OK |

Additional focused verification at product-code commit `1c898b6` passed: legal-hold/retention synchronous replication, direct-set copy precondition, FS preconditions, storage/bucket suites, and prior focused correctness/architecture review checks (`focused-s3api-object-lock-sync.log`, `focused-xl-direct-set.log`, `focused-fs-precondition.log`, `storage-bucket-suites.log`, and review logs).

## 3. Executed consumer, documentation, and release-adjacent gates

| Repository / gate | Result | Evidence / notes |
| --- | --- | --- |
| SDK at `85061b9`: `gofmt`, `git diff --check`, `go build ./...`, `go vet ./...` | **PASS** | `task-20-evidence/sdk-final-gates.log` |
| SDK at `85061b9`: full `GOWORK=off go test ./... -count=1` and `-race` | **PASS** | All 15 packages normal (`root 57.615s`) and race (`root 62.068s`) passed in `sdk-final-gates.log` |
| SDK at `85061b9`: executed `GOOS=linux GOARCH=386` focused attribute/checksum/event-hold/delete contract tests | **PASS** | `sdk-386-focused.log` (`0.006s`) |
| CLI at `c6327ca`: `gofmt`, `git diff --check`, `go build ./...`, `go vet ./...` | **PASS** | `task-20-evidence/cli-console-gates.log` |
| CLI at `c6327ca`: full `GOWORK=off go test ./... -count=1` and `-race` | **PASS** | All CLI packages passed in `cli-console-gates.log` |
| Console JS harness | **PASS** | `node buildscripts/test-console-web.js`: `88/88 console web behavior groups passed` (`cli-console-gates.log`) |
| Console Python unit suites | **PASS** | `PYTHONPATH=... python3 -m unittest discover -s buildscripts -p 'test_console_*.py' -v`: 50 tests OK (`cli-py-unit-tests.log`) |
| Console acceptance profiles (CLI `c6327ca` binary, server `643c283` binary, TLS/HTTP) | **PASS for each available profile** | `cli-acceptance/` logs and JSON: `single-http-readonly` 10, `single-tls-readonly` 10, `single-http-writes` 22, `single-http-settings` 21, `single-http-features` 17, `single-http-versioncopy` 14, `single-tls-versioncopy` 15, `single-tls-native` 25, `single-tls-relationship-iam` 29, `dual-http-readonly` 10, `dual-tls-readonly` 10. The initial `single-http-writes` attempt failed with retained `ConnectionResetError(104)` log; the rerun with disk-backed `TMPDIR` passed 22/22. `identity.txt` records separate CLI `c6327ca` and server `643c283` buildinfo blocks. |
| kits at `f70cb31` (unchanged): `gofmt`, `git diff --check`, `go build ./...`, `go vet ./...` | **PASS** | `task-20-evidence/kits-gates.log` |
| kits: default, `-race`, `-tags noasm`, `-race -tags noasm`, `CGO_ENABLED=1` cgo, and `-tags purego` test profiles | **PASS** | All six package runs passed for each profile in `kits-gates.log` |
| migrator at `2dae044`: `gofmt`, `git diff --check`, `go build ./...`, `go vet ./...`, `bash scripts/check-boundary.sh` | **PASS** | `task-20-evidence/docfix-migrator-checks.log` (`boundary checks: OK`) |
| migrator at `2dae044`: full `GOWORK=off go test ./... -count=1` and `-race` | **PASS** | All 5 packages passed normal and race (`docfix-migrator-checks.log`, `docfix-migrator-race.log`) |
| website at `8f3e5e8`: Zola build, link check, docs examples, nav/i18n consistency | **PASS** | `task-20-evidence/docfix-website-checks.log`, `docfix-website-i18n.log`: 104 pages / 0 orphans, `check_links: OK`, 15 example tests OK, no nav/i18n issues |
| charts at `7cbeac5` (unchanged): `helm lint` and `helm template` | **PASS** | `task-20-evidence/charts-gates.log`: 1 chart linted / 0 failed; template exit 0 |

### SDK final tests versus CLI's unchanged dependency pin

The SDK worktree final product-code commit `85061b9` includes post-`1635597` fixes for deferred Task 1–3 minors and formatting, and the SDK gates above ran against `85061b9`. The server/Mint/CLI dependency pin remains the approved earlier SDK revision `v8.0.2-0.20261227005821-16355978ebdf` (`1635597`). Therefore CLI full/race and Console acceptance tests ran against CLI's actual unchanged pin `1635597` (and server pin `d435b922`), not against SDK `85061b9`. This distinction is intentional: no repository silently claims to consume `85061b9`.

### Dependency, license, provenance, and release-adjacent checks

Evidence: `task-20-evidence/dependency-license-provenance-gate.log` plus the final re-review logs (`final-re-review-evidence.log`, `final-re-review-evidence-round2.log`).

`dependency-license-provenance-gate.log` was executed at server `643c283`, migrator `f2e7f7d`, and website `1e1b58f` (and the SDK/CLI/kits/charts revisions recorded in that log), not at the final product-code commits. Final product-code licensing, import, and AGPL-boundary verification rests on the final re-review logs at server `1c898b6`, migrator `2dae044`, and website `8f3e5e8` (specifically `final-re-review-evidence-round2.log`; `final-re-review-evidence.log` is an earlier pre-final-migrator review), not on that older gate log.

- Production/root `go.mod` files for server, SDK, CLI, kits, and migrator contain no direct `soulteary` or `minio` requirements and no `replace` directives; no `go.work` exists.
- Server, CLI, SDK, and kits do not import `github.com/openstor/migrator`. The production migrator root module imports only approved public Apache-2.0 OpenStor packages (`pkg/osxl`, `pkg/migration`, `pkg/s3/checksum`, `pkg/bucket/object/lock`) plus Apache-2.0 kits; MinIO dependency/source-build references are confined to the nested test-only driver module `test/e2e/driver/go.mod` and `Dockerfile.test` provenance fixtures.
- LICENSE and NOTICE are present in all seven repositories; CREDITS is present in server/SDK/CLI as before. Server commit `55cd8aa` corrected the `zeebo/xxh3` CREDITS link to `v1.2.1` matching `go.mod`/`go.sum`. Pre-existing dependency/license inventory drift beyond xxh3 remains a documented release-gate item (see Minor dispositions).
- No SBOM or release artifact was generated in this verification; release provenance/legal sign-off remains explicitly not verified.

## 4. Executed real-client E2E and capacity-scope evidence

### Local matrix at server `643c283`

Evidence: `task-20-evidence/local-matrix-run.log`, `task-20-evidence/local-matrix/matrix-summary.json`, `task-20-evidence/local-matrix/results/*.json`, and `*.version` files.

- Result: **PASS**, 11 runs and **88 coverage tags** across FS, single-pool Erasure, and multi-pool 2×4 Erasure topologies, using the pinned Go v2, JS v3, and boto3 clients above.
- Real-client coverage included ordinary/default-checksum and multipart upload/download, response validation, listings and checksum listings, attributes, GetPart in-progress/completed and errors, all ten checksum algorithms according to each client's modeled support, signed/unsigned streaming trailers, conditional copy/completion/delete success+failure+no-mutation, multipart VersionId, non-root IAM allow/deny for every new action/condition, restart persistence (FS/single-pool), explicit multi-pool 501 behavior, FS unsupported event-hold/versioning 501 negatives, and SSE-C/KMS/wrong-checksum negative paths.
- DeleteObjects checksum/ETag evidence was executed on all three clients on both FS and single-pool: each client used its normal SDK request-checksum path with captured wire `x-amz-checksum-crc32` matching the CRC32 of the captured XML body (JS v3 captured `CHJoXg==`, boto3 captured `1BFrpQ==`), exact wire-call counts were **4 on FS / 6 on single-pool** for every client, matched per-item ETag deleted the object, mismatched per-item ETag returned per-item `PreconditionFailed` with no mutation, duplicate/conflicting duplicates and ETag+VersionId rejection behaved without wrong mutation, and single-pool versioned deletion by VersionId deleted only the selected version.

### Two-cluster replication at server `643c283`

Evidence: `task-20-evidence/replication-run.log`, `task-20-evidence/replication/replication-summary.json`, and per-suite JSON under `replication/results/`.

- Result: **PASS**, 6 suites on two independent local single-pool Erasure clusters over TLS, with Object Lock, real Admin remote-target configuration, bucket replication, and a local transparent TCP fault proxy.
- Large multipart replication: 72 × 5 MiB SHA512 COMPOSITE parts (360 MiB logical data). Source persisted `xl.meta` part state was measured on all four source disks as **`partStateBytes=9342`** (`partStateSource=source-xl-meta`, `partStateMetadataDisks=4`, `partCount=72`), exceeding 8 KiB. Source and target ETag, VersionId, checksum digest, and part count matched; source status became `COMPLETED`; no orphan destination multipart upload remained.
- Controlled fault/retry: proxy log contains exactly `FAULT threshold=131072 bytes=139135` during the large multipart transfer; destination failed/aborted, source retry requeued and completed, and target ETag/VersionId/digest remained equal.
- Destination-time event-hold release: proxy log contains exactly `DELAY ms=3000 bytes=378120508`; evidence records `controlledDelayMs=3000`, `delayLogObserved=true`, `destinationTimeRelease=true`, `targetOffMinusSourceSeconds=3.002667872` (about 3 seconds), and `targetOffRetainedOnReread=true`, proving the target release time was computed from destination time under delay rather than copied from a source timestamp.
- SSE-C exclusion: source SSE-C object upload/readback succeeded with customer key, target never received the key, a control object replicated through the same queue, and the SSE-C source replication state remained `PENDING` with target absent.

### Historical four-node E2E/Mint and generated 10,000-part boundary at `5b90eb2`

Evidence: `task-19-evidence-fix-round-1/run-e2e.log`, `run-e2e-artifacts/`, `ten-thousand-parts.log` (all ignored SDD evidence).

- Four-node distributed topology: 4 nodes × 1 GiB loop-mounted ext4 drives, TLS, Webhook target; route driver, rolling restart, post-restart verification, Mint harnesses (`aws-sdk-go`, `healthcheck`, `security`, `versioning`), and distributed Go v2 501 assertions passed. `summary.txt` records `server_commit=5b90eb22...`.
- Generated 10,000-part API boundary: both `TestMultipartTenThousandPartsBoundaryFS` and `TestMultipartTenThousandPartsBoundaryXL` passed using generated test-binary-only PartState and empty/compacted physical part data, asserting the 10,000-part listing/state/completion boundaries (10,000 part IDs and list limit), the exact 50 TB logical ceiling (`50_000_000_000_000` bytes), and 5 MiB fixture part sizes. Separate existing unit/arithmetic checks cover the 5 TiB single-PUT and 5 GiB part/UploadPartCopy limits; the named boundary tests do not assert those limits. This is generated metadata/boundary evidence, **not** a physical 10,000 × 5 MiB upload.
- These historical runs were not rerun at final product-code commit `1c898b6`.
- **No physical 50 TB object, physical 5 TiB single PUT/direct CopyObject, physical 5 GiB part/UploadPartCopy, or physical 10,000 × 5 MiB upload was executed.** No such physical-capacity claim is made.

## 5. Cross-repository dispositions

| Repository | Final product-code commit | Disposition and evidence |
| --- | --- | --- |
| server | `1c898b6` | **Modified with tests/evidence.** S3 API modernization implementation, storage/replication/object-lock/checksum fixes, review fixes through `1c898b6`, and final gates as above. Verification evidence was recorded in `404fdbf`; the documentation correction commit containing this document is the current repository HEAD and changes no product code. |
| SDK | `85061b9` | **Modified with tests.** SDK wire contracts, checksum/limits/pagination, GetPart, event hold, multipart VersionId, conditional delete, and Task 1–3 minor fixes; final SDK gates run at `85061b9`. Server/Mint/CLI remain pinned to approved SDK `1635597`. |
| CLI/Console | `c6327ca` | **Modified with tests.** CLI event-hold/limits/errors, Console completion checksum/create-only/error mapping and limits; full Go normal/race, Console JS 88/88, Python unit suites, and available acceptance profiles executed. No unsupported Object Lock/replication/ILM Console page was added. |
| kits | `f70cb31` | **Unchanged with evidence.** No modern S3 change required; native/race/noasm/noasm-race/cgo/purego gates executed and passed. |
| migrator | `2dae044` | **Modified with tests/docs.** Fails closed on unsupported checksum/event-hold forms, validates/preserves modern metadata without importing server internals or AGPL code, keeps `TargetFormatVersion=1`, documents exact `d435b922` target pin and unpublished-proxy caveat. |
| website | `8f3e5e8` | **Modified with docs checks.** Added/updated EN/ZH compatibility, limits, retention, versioning, replication, CLI/SDK, migration and source-link documentation; Zola/links/examples/nav-i18n checks passed. |
| charts | `7cbeac5` | **Unchanged with evidence.** No chart change required; Helm lint/template passed at unchanged HEAD. |

Exact unpublished dependency pins and constraint:

- Server `go.mod` and Mint pin SDK `github.com/openstor/openstor-sdk/v8 v8.0.2-0.20261227005821-16355978ebdf` (`1635597`).
- CLI and migrator pin server `github.com/openstor/openstor v0.0.0-20261227040235-d435b92230d6` (`d435b922`); CLI also pins SDK `1635597`.
- These pinned commits are not published to public module proxies, so fresh external consumers cannot resolve them from public proxies until publication occurs. Earlier local builds used command-scoped `GOPRIVATE` plus local Git `insteadOf` resolution for the local SDK repository; no `replace`, `go.work`, or persistent repository/global Git configuration was added.

## 6. Independent review history and final approvals

| Review stream | History and fixes | Final verdict |
| --- | --- | --- |
| Correctness / security | Initial final review found Object Lock overwrite/delete TOCTOU race (handler precheck outside backend commit lock), replication stale metadata snapshot (metadata-only changes ignored), boundary/mutable-state regressions, and second-truncated destination MTime comparison. Fixes: backend `MutationPrecondition` evaluated under destination/object lock across Put/Copy/Complete/Post/Extract/Delete/DeleteObjects; canonical replication metadata snapshot comparison plus per-object/version serialization and nanosecond destination MTime; boundary/mutable-state elimination; `7de3eed`, `e2ab13e`, `bb5e0ce`, `7997307`, `3bc1555`, `55cd8aa`, `2018429`, `dfb3076`, `f62002e`. Re-review then found synchronous legal-hold/retention replication re-entering the held object metadata lock and `ErasureSets.CopyObject` dropping `MutationPrecondition`; fixed by `61b1ab4` (release lock before `scheduleReplication` with exactly-once unlock and fresh authoritative source read) and `1c898b6` (propagate precondition under destination lock and remove redundant condition). | **APPROVE** (round 2 at `1c898b6`); no Critical/Important. Remaining test-only Minor: sync fake-target test enhancement. |
| Architecture / simplification | Found four package-boundary violations (`bucket -> storage/multipart`, `multipart -> crypto`, `xlmeta => crypto`, `types -> object/lock`), `FileInfo` 19→20-field MessagePack tuple change, and new mutable package slices/sentinels. Fixes restored domain layering via `pkg/s3/checksum` and `internal/crypto`/FS runtime hooks, removed `types -> objectlock`, recorded narrow approved edges and `pkg/s3/checksum` ownership in spec/ledger/public-contract, restored original 19-field `FileInfo` tuple/golden bytes with typed `MetadataPatch` REST v33 fail-closed patch transport, replaced mutable slices with predicates/immutable constructors, and converted new error sentinels to typed constants (`e2ab13e`, `bb5e0ce`, `7de3eed`). Centralized cross-copy checksum conversion in `pkg/s3/checksum`, canonicalized test ARNs, and corrected CREDITS xxh3 version. | **APPROVE** (architecture re-review; target boundary 0 violations / 0 unexpected mutable state; later `1c898b6` target boundary re-passed in correctness/evidence re-review); no Critical/Important. Remaining Minors: optional machine-specific `targetRules` for `pkg/s3/checksum`, test-only crypto hook import in FS test helpers. |
| Evidence / documentation / licensing | Found stale Chinese migrator README, SSE-KMS claims in website limits, stale Chinese retention wording, incomplete package-boundary/proxy caveats, conflicted `identity.txt`, overstated initial acceptance failure cause, missing residual-minor dispositions, stale CREDITS xxh3 statement/report wording, and English migrator README pin/caveat parity gap. Fixes updated migrator EN/ZH README and docs (`672c964`, `f2e7f7d`, `2dae044`), website EN/ZH limits/retention/compatibility/migrator docs and commit-pinned Chinese source links (`8f3e5e8`, `1e1b58f`), regenerated `identity.txt`, corrected retained-failure wording, marked historical gate-report sections superseded, listed residual minor dispositions, corrected CREDITS xxh3 statement, and fixed `final-quick-gates.log` gofmt wording in `task-20-gate-report.md`. | **APPROVE** (round 2 at `1c898b6`); no Critical/Important. Remaining Minor: pre-existing CREDITS drift beyond xxh3. |

All three independent review streams now approve with only non-blocking Minor notes. No Critical or Important finding remains open.

## 7. Remaining non-blocking Minor dispositions

### Residual Minors and follow-up notes from Tasks 10–19

| Task | Minor | Disposition |
| --- | --- | --- |
| Task 10 | Aborting a quarantined upload leaves its temporary replacement backup orphaned. | Deferred fail-closed cleanup edge; the quarantined upload cannot complete and recoverable backup data is retained rather than silently deleted. Not fixed; recorded in the Task 10 final-review observations in `progress.md`. |
| Task 10 | Quorum-only backup cleanup can conservatively quarantine later operations when restoration succeeds on quorum but not every participating disk. | Deferred conservative quarantine behavior; prevents unsafe completion or deletion when restoration is incomplete. Not fixed; recorded in the Task 10 final-review observations in `progress.md`. |
| Task 11 | Test-only/nonproduction direct-call edges: nil metadata plus destination lock map (an inconsistent direct-call shape), multi-pool nil-runtime wrappers, and duplicate `ErasureSets` pointers (test helper only). | Deferred/nonproduction only; not reachable through supported production S3 paths. Not fixed; recorded in the Task 11 final-review notes in `progress.md`. |
| Task 11 | Multi-pool HTTP suite lacks an explicit mixed `ObjectLocked` + authorization-denial scenario. | Deferred test-coverage gap; deterministic two-pool storage tests cover denial abort and per-item `ObjectLocked` behavior separately, but the mixed multi-pool HTTP test was not added or executed. Not fixed; recorded in the Task 11 final-review notes in `progress.md`. |
| Task 12 | Active-active replication proxying for `GetObjectAttributes` was deliberately outside Task 12; the handler reads local `GetObjectInfo` only and adds no replication proxy path. | Not implemented and not verified; follow-up decision recorded in `task-12-report.md`, also listed under "Explicitly not verified". Not fixed. |
| Task 13 | Corrupt residual upload metadata can return a conversion/generic error before the completed-ledger `InvalidUploadID` ruling; `PutObjectPart` may stream temp data before rejection. | Deferred fail-closed edge; no upload-state mutation or completed-byte exposure; requires corrupted residual metadata alongside a completed ledger record. Documented in `task-13-re-review-round-4.log` and gate report. |
| Task 13 | Unlocked `ListMultipartUploads` can transiently fail with file-not-found if concurrent completion/cleanup removes an entry. | Deferred concurrency fail-closed edge; no completed/superseded bytes exposed; adding locking or targeted skip has lock-order/performance implications outside verification scope. Documented in `task-13-re-review-round-4.log`. |
| Task 14 | Listing checksum validation recomputes multipart CRC combinations per listed object (metadata-only CPU cost). | Deferred low-risk performance Minor; no correctness/security defect and caching would add state/complexity. The other Task 14 orphan-completed-GetPart `PartState` Minor was fixed in `45c4303` with fixture follow-up `643c283` and verified. |
| Task 15 | Streaming archive extraction evidence traceability nit (`task-15-r2-characterization-extract.log` non-verbose/earlier timestamp). | Evidence-only Minor; characterization test of stop-on-error behavior was independently rerun green in `task-15-re-review-round-2.log`; historical log retained unmodified. |
| Task 16 | Corrupt OFF-state with disagreeing fixed retain-until and HighWater can lower a floor during OFF→OFF mode strengthening. | Deferred defense-in-depth edge unreachable through supported normal paths; APIs keep values aligned. Documented in gate report. |
| Task 17 | Single combined all-flags Console acceptance process on one shared fixture bucket hits a settings-before-features versioning ordering collision. | Deferred harness isolation issue, not a product defect; every individual profile passed independently. Combined all-flags run remains explicitly not verified. Earlier Task 17 evidence provenance nit is evidence-only; independent rerun reproduced the same defect and current tests pass. |
| Task 18 | Migrator README introduction package list and Chinese website marker-compacted wording. | Fixed in migrator `f2e7f7d` and website `1e1b58f`; further README target-pin/proxy parity fixed in migrator `2dae044`. Website Task 18 RED-log provenance nit is evidence-only; re-review independently reproduced baseline RED (23 failures). |
| Task 19 | DeleteObjects wire-call count and replication delay association evidence nits. | Resolved in server `30aaa02` and `96cee9f`; final Task 20 evidence records exact 4/6 counts and exact `DELAY ms=3000 bytes=378120508` plus 3.0027 s target delta. No Task 19 evidence nits remain. |

### Final review Minor notes

- **Sync fake-target test enhancement (test-only, optional):** `internal/s3api/object-lock-sync-replication_test.go` fake target `headerFn` echoes source metadata in HEAD responses rather than recording actual replicated PUT/HEAD state. Lock/unlock/source-status behavior is independently tested, and production metadata-only `CopyObject`/`UpdateReplicationRetention` transport was inspected intact; a future test enhancement can record fake-target state directly. No production defect identified.
- **`pkg/s3/checksum` machine-specific `targetRules` (optional):** `buildscripts/architecture-ledger.json` does not have a dedicated `targetRules` entry for `pkg/s3/checksum`; it inherits the generic `pkg/` leaf rule enforcing no `internal`/`cmd` imports, and the spec/package table/public-contract records its ownership. A future ledger refinement could machine-enforce the external primitive allowlist specifically. No boundary violation remains.
- **Test-only crypto hook import (optional):** `internal/storage/fs/test_helpers_test.go` imports `internal/crypto` only in test-only runtime-hook stubs. Production `internal/storage/fs` remains crypto-free and the target dependency graph is clean; a strict test-edge policy could later replace the stub with a non-crypto test double. No production boundary violation remains.
- **Pre-existing CREDITS drift beyond xxh3 (release-gate item):** Server `CREDITS` still has pre-existing version/link drift for other dependencies (for example `gofiber/fiber/v3` `v3.8.0` in `go.mod` vs `v3.3.0` in CREDITS, and `beevik/ntp` `v1.6.0` vs `v1.5.0`). This predates the modernization and was not introduced here; the xxh3 drift itself was corrected in `55cd8aa`. Full provenance/SBOM reconciliation remains an explicit release gate.

## 8. Explicitly not verified

The following are **not verified** and are not claimed as passing anywhere in this record:

- **Physical capacities:** physical 50 TB object, physical 5 TiB single PUT/direct CopyObject, physical 5 GiB part/UploadPartCopy, and physical 10,000 × 5 MiB upload. Capacity evidence is unit/arithmetic/generated-metadata boundary testing only.
- **Docker/container build and Debian bookworm Python 3.11 execution:** `Dockerfile.e2e` was not built or run; the bookworm Python 3.11 boto3 runtime environment was not executed (host Python 3.13.12 was executed).
- **External/cloud/live-NTP/network partitions:** external AWS/cloud or remote MinIO/OpenStor endpoints, live NTP/clock-skew services, real network partitions/latency/timeout failover, multi-node hostile network conditions, and multi-node multi-pool clusters were not run. Local proxy fault/retry and delay are not real WAN partitions; process restart is not power loss.
- **Published proxy resolution:** public Go module proxy resolution of unpublished pins `d435b922` and `1635597` was not done and is not possible until publication; external consumer builds resolving those pins from public proxies remain unverified.
- **OIDC/Keycloak/release-pair browser suites:** browser acceptance requiring OIDC/Keycloak or published release-pair artifacts was not executed; only the available non-OIDC HTTP/TLS/native/relationship Console profiles listed above ran.
- **Non-Linux platforms:** native Windows/macOS/other non-Linux platform runs were not executed, and server builds remain 64-bit-only targets; SDK `linux/386` focused contract tests were executed, not 32-bit server support.
- **Four-node rerun at final product-code commit:** four-node 4×1 GiB E2E/Mint evidence remains historical at `5b90eb2` and was not rerun at `1c898b6`; likewise Task 20 local matrix/replication and Console acceptance ran at `643c283`, not `1c898b6`.
- **Combined all-flags Console acceptance as one process:** the combined all-flags invocation on a shared fixture bucket has a known ordering collision; only individual profiles passed independently.
- **Active-active replication proxying for `GetObjectAttributes`:** deliberately outside Task 12 and not implemented or verified; the handler reads local `GetObjectInfo` only and provides no replication proxy path for peer-local objects.
- **Mixed `ObjectLocked` + authorization-denial multi-pool HTTP scenario:** deterministic storage-layer tests cover denial abort and per-item `ObjectLocked` behavior separately, but the explicit mixed multi-pool HTTP regression test was not added or executed.
- **Full default boundary/vet gates as PASS:** they are not passing. Current post-`404fdbf` evidence `final-vet-current.log`/`final-vet-current.exit` records `vet_exit=1` on only four pre-existing `pkg/argon2` assembly diagnostics reproduced at baseline; current default-boundary evidence `final-boundary-default-current.log`/`final-boundary-default-current.exit` records `boundary_exit=1` with 0 boundary graph violations, 184 pre-existing unexpected mutable state (372 mutable vars / 1 service locator), and the exact missing default sibling CLI path `cli-gate: CLI checkout not found or missing go.mod: /home/duanhongyi/Sources/openstor/openstor/.worktrees/openstor-cli`. Target mode with explicit `--cli-root` passes in `final-boundary-target.log` with zero boundary violations and zero unexpected mutable state.
- **SBOM/release artifact generation and legal sign-off:** no SBOM, release artifact build, signing, publication, or legal/provenance sign-off was executed; pre-existing CREDITS inventory drift beyond xxh3 remains.

## 9. Evidence and SDD ledger paths

SDD ledger root (ignored, not committed): `.superpowers/sdd/2026-12-25-openstor-s3-api-modernization/`

Key evidence paths:

- Ledger and reports: `progress.md`, `task-20-gate-report.md`, `task-20-report.md`, `task-20-gates.log`, `task-19-report.md`, `task-17-report.md`, `task-18-report.md`, `task-13-report.md` through `task-16-report.md`.
- Final server gates/fix evidence: `task-20-evidence/final-fix-server/` (including `final-quick-gates.log`, `final-short-all.log`, `final-race-matrix.log`, `final-vet-current.log`, `final-vet-current.exit`, `final-boundary-target.log`, `final-boundary-default-current.log`, `final-boundary-default-current.exit`, `final-dependency-versions.log`, `final-argon2-baseline-diff.log`, `focused-s3api-object-lock-sync.log`, `focused-xl-direct-set.log`, `focused-fs-precondition.log`, `storage-bucket-suites.log`, `objectlock-toctou-red.log`/`green*.log`, `replication-snapshot-red.log`/`green*.log`, `sync-replication-red.log`/`green.log`, `copy-precondition-red.log`/`green.log`, `fileinfo-red.log`/`green-focused.log`, `architecture-red.log`/`green*.log`, `mutable-red.log`/`green*.log`; the earlier pre-`1c898b6` `final-vet.log`, `final-vet-exit.log`, and `final-boundary-default.log` remain as historical logs and are not cited as final product-code evidence).
- Consumer gates: `task-20-evidence/sdk-final-gates.log`, `sdk-386-focused.log`, `cli-console-gates.log`, `cli-py-unit-tests.log`, `kits-gates.log`, `docfix-migrator-checks.log`, `docfix-migrator-race.log`, `docfix-website-checks.log`, `docfix-website-i18n.log`, `charts-gates.log`; `dependency-license-provenance-gate.log` was executed at server `643c283`, migrator `f2e7f7d`, website `1e1b58f`, while final product-code licensing/import verification rests on `final-re-review-evidence-round2.log` at server `1c898b6`, migrator `2dae044`, website `8f3e5e8`.
- Console acceptance: `task-20-evidence/cli-acceptance/` (`identity.txt`, per-profile `.log`/`.json`) and `cli-acceptance-run.log`.
- E2E at server `643c283`: `task-20-evidence/local-matrix-run.log`, `task-20-evidence/local-matrix/matrix-summary.json`, `task-20-evidence/local-matrix/results/`, `task-20-evidence/replication-run.log`, `task-20-evidence/replication/replication-summary.json`, `task-20-evidence/replication/results/`, `task-20-evidence/local-matrix/*.version`, `task-20-evidence/replication/openstor.buildinfo`.
- Historical Task 19 E2E at server `5b90eb2`: `task-19-evidence-fix-round-1/run-e2e.log`, `run-e2e-artifacts/`, `ten-thousand-parts.log`, `local-matrix/`, `replication/`.
- Independent review logs: `final-review-correctness-security.log`, `final-review-architecture.log`, `final-review-evidence-docs.log`, `final-fix-server.log`, `final-fix-server-round2.log`, `final-fix-docs.log`, `final-fix-docs-round2.log`, `final-re-review-correctness.log`, `final-re-review-correctness-round2.log`, `final-re-review-architecture.log`, `final-re-review-evidence.log`, `final-re-review-evidence-round2.log`, plus per-task review/re-review logs `task-*-review*.log` and `task-*-re-review*.log`.
- Product review is committed at `docs/reviews/2026-12-25-openstor-s3-modernization-verification.md`; historical superseded descriptions remain in the SDD gate report with explicit supersession notices.
