# OpenStor Post-S3 Quality Refactor — Final Verification

Date: 2026-12-27

Plan: `docs/plans/2026-12-27-openstor-post-s3-quality-refactor.md`
Execution branch: `post-s3-quality-refactor` (base repository `main` at `c63a380`; plan/review docs commit `6188414`)
Integrated product/test HEAD after compression cleanup: `7bc7d62` (`7bc7d62cdc4fa2d5bed964e566951fcb5c09f383`)
Current product/test HEAD after PR CodeQL remediation: `480ac4b` (`480ac4b03bb82e76a5600ac8720959692fbc7d74`).
Compression cleanup addendum: `docs/reviews/2026-12-27-openstor-quality-refactor-compression-cleanup.md` (commits `4130f5f`, `7bc7d62`).
The verification report and compression cleanup addendum are docs-only commits.

## Commits and evidence

All 22 plan tasks completed:

- Phase 0: `90922cf` — reproducible AST/scanner baseline metrics and baseline evidence.
- Phase 1: `866855d`, `ca9b4a4`, `5e0676b`, `e8c6944`, `b72a2e9`, `187f7e7`, `10f1bba`, `1b695f0`; evidence `4bb9e1b`.
- Phase 2: `2f74193`, `0571e56`, `c072c41`; evidence `213e365`.
- Phase 3: `bd5741b`, `3439ebf`, `5451af5`, `1edfb02`, `a370ebd`, test-fixture fix `f3a0c07`; evidence `8cf5770`.
- Phase 4: `6c6ed1b`, `e4f7c04`, `3730592`, `048aa51`; evidence `a969fd7`.
- Final independent-review fixes: `895f5df` (CopyObject source reader rollback close + regression assertion), `55b6c94` (scenario comparator rejects empty captures and reports package failures).
- Compression cleanup follow-up: `4130f5f` (reuse write preflight/decoded-length parsing), `7bc7d62` (remove redundant state and fixture keep-alives). See `docs/reviews/2026-12-27-openstor-quality-refactor-compression-cleanup.md` for cleanup-specific verification and metrics.
- PR CI/CodeQL remediation: `941ed3d` (XML encoding, POST redirect validation, retention bounds and lint), `f707264` (keepalive writer separation, behavior-preserving path normalization, and focused URL tests), `480ac4b` (validate and convert the same local duration value).
- Phase evidence: `docs/reviews/2026-12-27-openstor-post-s3-quality-refactor-{baseline,phase-1,phase-2,phase-3,phase-4}.md`.

## Implemented scope

- Split eight oversized `internal/s3api` orchestrators into operation-local private phases; public handlers stay small (Copy 34 / Put 35 / PostPolicy 34 / DeleteMultiple 16 / UploadPart 29 / CopyPart 37 / Complete 33 / GetPart 54 lines in the final metric snapshot). `GetObjectHandler` remained the planned no-op at 268 lines/52 branches.
- Preserved rebound request state for Object Lock defaults (`putObjectState.request`, `copyObjectState.request` + separate `sourceAuthBase`, `postPolicyState.request`), rollback cleanup for partially acquired resources, and exact protocol/auth/error ordering.
- Added/used only proven shared domains: write preflight layer/default SSE, metadata case-fold deletion, upload-part query parser, upload identity/version predicate, checksum logical-size validation, exact-first metadata lookup, event-hold scalar parser, and three multipart pure helpers (`ResolveCompletedPart`, `ApplyCompletionMetadata`, `AddLogicalPartSize`).
- Conservative Phase 3 work: exact sentinel error mapping table only (dynamic type switch unchanged), guarded `Algorithm.String()` mapper, no-fast-path metadata variants kept separate, and explicit replication phases with correct no-publish early exits.
- Phase 4 fixture consolidation: runtime JSON scenario comparator + semantic ledger, exact request/reader wrapper reuse, three first-match header readers, success-only object seeding, and six initiate+part-1 flows. FS/XL/multipart and other test suites were recorded as reviewed no-ops because remaining helpers encode distinct engine/negative semantics or already reuse local helpers.
- No generated/protected file changed; protected manifest diff remained empty (27 files); no new dependency, package, service, compatibility alias, or generated-code edit.

## Final gates at HEAD `55b6c94`

Commands captured under `/tmp/openstor-final-gates/`:

| Gate | Result |
| --- | --- |
| `gofmt -l .`; `git diff --check`; `GOWORK=off go build ./...` | **PASS** (gofmt empty; diff-check exit 0; build exit 0). |
| `GOWORK=off go vet ./...` | **FAIL (pre-existing environment/baseline)**: exactly the same four `pkg/argon2/blamka_amd64.s` amd64 diagnostics reproduced at baseline. Report as failed, not passed. |
| Vet excluding `pkg/argon2` | **PASS** (exit 0). |
| Full `GOWORK=off go test -timeout 50m ./... -count=1` | **FAIL only `pkg/disk.TestFree`** (`Unexpected FSType UNKNOWN`) on this host's btrfs; reproduced identically in the untouched main checkout at baseline. Every other package passed. |
| `race.sh --shard=main` | **FAIL only `pkg/disk.TestFree`** (same baseline btrfs environment failure); every other package race-passed. |
| `race.sh --shard=multipart` | **PASS** (`cmd` no tests to run). |
| Touched 8-package normal/race matrix | **PASS** in Phase 4 and final `internal/s3api` rerun; final `internal/s3api` normal 279.628s / race 557.336s; all storage/bucket/checksum/lock/types packages passed. |
| Boundary target (`--cli-root /home/duanhongyi/Sources/openstor/openstor-cli`) | **PASS**: 88 packages, 0 violations; 186 mutable vars, 0 unexpected; 0 public/CLI contract errors. |
| `test_dependency_versions.py` | **PASS** 14/14. |
| `make check-gen` | **Not verified**: pinned `msgp` and `stringer` are not installed on host. Protected manifest/diff evidence is clean. |
| Final metrics compare | **PASS** schema 1; protected manifest diff empty. |

## Real-client and Console E2E

- Built `Dockerfile.e2e` from final HEAD with `podman` (`openstor-refactor-e2e:55b6c94...`); image build passed.
- Local AWS-client matrix: **PASS 11 runs / 88 coverage tags** using the image plus a temporary derived image that only adds missing Debian runtime `libatomic1` (existing `Dockerfile.e2e` lacks it; Node 26 runner otherwise cannot load). Evidence: `/home/duanhongyi/.cache/openstor-final-e2e-local2/artifacts/matrix-summary.json`, log `/tmp/openstor-final-gates/e2e-local-final2.log`.
- Two-cluster replication E2E: **PASS 6 suites** with exact final base image. Evidence: `/home/duanhongyi/.cache/openstor-final-e2e-replication2/artifacts/replication-summary.json`, log `/tmp/openstor-final-gates/e2e-replication-final2.log`.
- Distributed four-node E2E: **Not verified** — `podman --privileged` under rootless mode cannot create loop devices (`losetup: Permission denied`); no privilege escalation was attempted. Per plan, full distributed acceptance is therefore not claimed.
- Console/CLI integration: **PASS** all three separate profiles on `single-http,single-tls` using final server binary and TMPDIR on `/home` (required only to avoid `/tmp` tmpfs exhaustion): writes 22+22 groups, features 17+17, version-copy 14+15. Evidence `/home/duanhongyi/.cache/openstor-final-console/final-*.json` and logs.

## Cross-repository dispositions

All sibling worktrees were clean at final verification; this implementation changed only `openstor/openstor` (server, buildscripts, docs).

- `openstor/openstor-sdk`: **unchanged with evidence**; full normal and race tests **PASS** (`/tmp/openstor-final-gates/sdk-test.log`, `sdk-race.log`), clean worktree.
- `openstor/openstor-cli` (CLI + Console): **unchanged with evidence**; Console integration profiles passed against final server binary, clean worktree.
- `openstor/migrator`: **unchanged with evidence**; full normal/race tests and `scripts/check-boundary.sh` **PASS** (`migrator-test.log`, `migrator-race.log`, `migrator-boundary.log`), clean worktree.
- `openstor/openstor-kits`: **unchanged with evidence**; clean worktree, no primitive/architecture/license change.
- `openstor/website`: **unchanged with evidence**; clean worktree, no user-visible behavior/config/compatibility/limit/deployment contract changed.
- `openstor/charts`: **unchanged with evidence**; clean worktree, no deployment/topology/secret/upgrade change.
- Release assets/SBOM/NOTICE/CREDITS/provenance and sibling pins: **deliberately unchanged**; no dependency/generated/license/release workflow change and no publication.

## Final metrics before compression cleanup (repo baseline → `55b6c94`)

- Non-test Go files/effective lines: 699 → 709; effective 131,399 → 131,904 (**+505**). Handwritten non-test `+505`; generated non-test/test files and lines unchanged (`0`).
- Test Go files/effective lines: 436 → 443; effective 107,917 → 108,245 (**+328**). Scoped `s3api`+FS+XL+multipart test effective lines: 64,615 → 64,908 (**+293** due new focused characterization tests; Phase 4 itself removed 84 effective test lines vs Phase 3).
- Non-test functions 5,665 → 5,719; average span 21.474 → 21.217; max non-test span 683 → 342 (max now an E2E client `scenarioIAMModernAllowDeny`, not a product handler). Public handler spans are small as listed above.
- Overall repository effective-line compression target (historical 10%) is **not met**. A follow-up cleanup at `7bc7d62` removes a further 49 non-test effective lines; final cleanup deltas are `+456` non-test and `+390` test against the Task 1 baseline, documented in the addendum. Safe surveyed candidates were exhausted; no check/scenario was deleted to force a line quota. The plan explicitly treats numeric targets as measurements, not drift-inducing gates.

## Independent review and closure

Fresh-context independent review of `c63a380..a969fd7` returned **REVISE** with one Critical finding and one Minor finding:

- Critical: `openCopyObjectSource` leaked an opened source reader/read lock on post-open validation failures. Fixed in `895f5df` with an explicit rollback-close guard and regression assertion in `TestObjectSizeDirectCopyUsesLogicalActualSize` (cleanup count exactly 1).
- Minor: scenario comparator accepted empty captures and ignored package-level failures. Fixed in `55b6c94` with terminal-event presence validation and package-failure findings; 4 comparator unit tests pass.
- Follow-up review of the fixes returned **APPROVE (fix scope)** with no remaining Critical/Important findings. A separate independent review of compression cleanup commits `4130f5f`/`7bc7d62` also returned **APPROVE** with no new findings. Residual note: semantic unnamed table rows remain manual ledger evidence, not mechanically cross-referenced.

## PR CI and CodeQL remediation addendum

GitHub CodeQL initially reported four new PR alerts at `941ed3d`: reflected XSS in the complete-multipart keepalive writer, an incomplete leading-slash check in shared object-key normalization, and two `uint64` to `int64` event-hold duration conversions. SARIF data-flow inspection drove three bounded fixes:

- The custom `whiteSpaceWriter.Write` override was removed. Keepalive writes now explicitly mark the writer state, while final XML uses the embedded response writer; the existing duplicate-`WriteHeader` guard remains. This removes the new sink that combined all XML response data flows without changing the response lifecycle.
- `trimLeadingSlash` now uses `strings.TrimPrefix` while preserving rooted `path.Clean` and trailing-slash behavior. A standalone differential check compared old and new implementations for 97,656 inputs over `/`, `\\`, `a`, `.`, and `%` with zero mismatches. `TestTrimLeadingSlash` and `TestObjectLocationKeepsObjectDataInPath` cover repeated separators, backslashes, parent segments, and encoded separators. The separate `success_action_redirect` hardening remains: only absolute HTTP(S) URLs with a host and no backslash in the parsed path are accepted.
- `EventHoldDuration.TotalDays` copies each pointer-referenced duration into a local variable, checks the existing protocol bounds (36,500 days or 100 years), and converts that same local value. This addresses both overflow safety and CodeQL's inability to equate repeated pointer dereferences.

Executed remediation gates:

- Patch-scoped `golangci-lint`: **PASS**, 0 issues.
- `go test ./internal/s3api ./pkg/bucket/object/lock -count=1`: **PASS** (`internal/s3api` 281.445s).
- `go test -race ./internal/s3api ./pkg/bucket/object/lock -count=1`: **PASS** (`internal/s3api` 561.910s).
- Focused event-hold/Object Lock/bucket-policy tests after the final local-value change: **PASS** (34.790s); lock package normal/race: **PASS**.
- GitHub CodeQL workflow `52207628008`: **PASS** for Go, JavaScript/TypeScript, Python, and Actions. PR CodeQL check-run `161443967824`: **PASS**. The API query for open CodeQL alerts on PR #16 returned **0** at `480ac4b`.

The main branch still lists eight baseline alerts until this PR merges. Alerts 41/42 are the duration conversions fixed here. Alerts 43-48 are generic `go/unsafe-quoting` findings around required ETag quotes. Their SARIF paths over-approximate entire metadata maps into `ObjectInfo.ETag`; the actual sinks are XML-encoded responses, `url.Values.Encode`, or HTTP ETag formatting, not SQL/shell interpreters. They were neither suppressed nor changed with protocol-invalid backslash escaping in this PR. A separate ETag trust-boundary review is required before altering that baseline behavior.

## Explicitly not verified / residual limitations

- `pkg/disk.TestFree` on host btrfs (`UNKNOWN` FSType) — baseline environment failure, not product regression.
- Full `go vet ./...` baseline `pkg/argon2/blamka_amd64.s` assembly diagnostics; excluding argon2 passes.
- `make check-gen` (pinned `msgp`/`stringer` unavailable).
- Distributed four-node E2E/Mint and privileged loop mounts (rootless podman permission denied).
- Physical 50 TB / 5 TiB / 5 GiB / physical 10,000 × 5 MiB capacity scenarios; non-Linux/Windows/macOS native runs; OIDC/Keycloak or browser suites; external/cloud/WAN network partitions.
- The exact historical plan line-reduction targets were not reached; this is recorded as a measurement outcome, not a hidden pass.
