# Post-S3 Quality Refactor Baseline Evidence

Date: 2026-12-27

Plan: `docs/plans/2026-12-27-openstor-post-s3-quality-refactor.md`
Plan SHA-256: `3f0f2c98f14c06bac1fbb33c96ef109a63764681add32a838695a2e598c52309`
Execution worktree: `/home/duanhongyi/Sources/openstor/openstor/.worktrees/post-s3-quality-refactor`
Execution base commit: `6188414` (branch `post-s3-quality-refactor`, on top of `c63a380`)

## Trigger and eligibility

- `git merge-base --is-ancestor 1c898b6 HEAD`: **PASS**.
- The prescribed historical file `.worktrees/s3-api-modernization/.superpowers/sdd/2026-12-25-openstor-s3-api-modernization/progress.md` is absent. It was not fabricated. Per the plan, the owner's instruction to start implementation after being informed of the replacement trigger evidence is recorded as acceptance of `docs/reviews/2026-12-25-openstor-s3-modernization-verification.md` plus merged ancestry as replacement integration evidence.
- The worktree was clean before Task 1 changes (`git status --short --branch` showed only the branch header).
- Evidence logs are under `/tmp/openstor-refactor-baseline/` during execution; the repository remains free of harness scratch files.

## Baseline gate outcomes

All Go commands used `GOWORK=off`. The initial normal-suite run inherited `/tmp` (31 GiB tmpfs, ~1.4 GiB free) and failed only with the environment error `Storage reached its minimum free disk threshold` in six multi-pool fixtures. The same suite was rerun with `TMPDIR=/home/duanhongyi/.cache/openstor-refactor-tmp` on `/home` (1.6 TiB free); this was an environment resolution, not a code change or a waived assertion.

| Gate | Command | Outcome |
| --- | --- | --- |
| Formatting | `gofmt -l .` | **PASS** (empty output) |
| Whitespace | `git diff --check` | **PASS** (exit 0) |
| Build | `GOWORK=off go build ./...` | **PASS** (exit 0) |
| Full vet | `GOWORK=off go vet ./...` | **FAIL (pre-existing baseline diagnostics)** — four `pkg/argon2/blamka_amd64.s` amd64 messages (`invalid offset a+24(FP); expected a+8(FP)` at lines 202/225, and `frame pointer is clobbered before saving` at lines 203/226). Recorded as failed, not passed. |
| Vet excluding independently isolated argon2 package | `GOWORK=off go vet $(GOWORK=off go list ./... \| rg -v '^github.com/openstor/openstor/pkg/argon2$')` | **PASS** (exit 0) |
| Touched-package normal | `GOWORK=off go test ./internal/s3api ./internal/storage/fs ./internal/storage/xl ./internal/storage/multipart ./internal/bucket ./internal/storage/types ./pkg/s3/checksum ./pkg/bucket/object/lock -count=1` | **PASS** with `TMPDIR` on `/home`: all 8 packages ok (`internal/s3api 279.802s`, FS `8.376s`, XL `23.786s`, multipart `0.007s`, bucket `4.162s`, types `0.014s`, checksum `0.107s`, lock `0.007s`). |
| Touched-package race | `TMPDIR=... CGO_ENABLED=1 go test -race <same 8 packages> -count=1` | **PASS**: all 8 packages ok (`internal/s3api 559.141s`, FS `15.884s`, XL `29.793s`, multipart `1.044s`, bucket `5.420s`, types `1.028s`, checksum `2.322s`, lock `1.028s`). |
| Target boundary | `python3 buildscripts/check_package_boundaries.py --mode target --cli-root /home/duanhongyi/Sources/openstor/openstor-cli` | **PASS**: 88 project packages, 0 violations, 0 unexpected mutable state, 0 public-contract errors, 0 CLI errors. |
| Dependency versions | `python3 buildscripts/test_dependency_versions.py` | **PASS**: 14/14 tests OK. |
| Generated check | `GOWORK=off make check-gen` | **Not verified**: pinned `msgp` and `stringer` executables are absent on the host. The complete protected manifest below is recorded for later diff checks. |
| Full repository tests / race shards | `GOWORK=off go test -timeout 50m ./...`; `buildscripts/race.sh` | **Not verified** at baseline; these are scheduled for final acceptance in Task 22. |

## Reproducible metrics baseline

Command:

```bash
GOWORK=off go run buildscripts/refactor_metrics.go snapshot --root . --output /tmp/openstor-refactor-before.json
GOWORK=off go run buildscripts/refactor_metrics.go compare --before /tmp/openstor-refactor-before.json --after /tmp/openstor-refactor-before.json --output /tmp/openstor-refactor-before-delta.json
```

The self-comparison total delta is zero. Snapshot schema version: `1`. Metrics at execution base `6188414`:

| Metric | Value |
| --- | ---: |
| Non-test Go files | 699 |
| Non-test raw lines | 173,319 |
| Non-test effective lines | 131,399 |
| Handwritten non-test files / effective lines | 683 / 122,687 |
| Generated non-test files / effective lines | 16 / 8,712 |
| Test Go files | 436 |
| Test raw lines | 129,920 |
| Test effective lines | 107,917 |
| Handwritten test files / effective lines | 427 / 104,905 |
| Generated test files / effective lines | 9 / 3,012 |
| Non-test functions / average span / max span | 5,665 / 21.47396293027361 / 683 |
| Test functions | 3,660 |
| Packages / function records | 93 / 9,325 |

The baseline differs from the planning-time `31ce920` measurement because the branch includes later repository commits; the execution commit is the authoritative baseline for every later delta.

## Protected/generated file manifest (27 files)

The following files must not be hand-edited; Task 22 compares the after manifest and diff against this list:

```text
internal/bucket/metadata_gen.go
internal/bucket/metadata_gen_test.go
internal/metacache/bucket_gen.go
internal/metacache/bucket_gen_test.go
internal/metacache/metacache_gen.go
internal/metacache/metacache_gen_test.go
internal/s3api/apierrorcode_string.go
internal/s3api/format_string.go
internal/s3api/osmetric_string.go
internal/s3api/stserrorcode_string.go
internal/storage/types/datausage_gen.go
internal/storage/types/datausage_gen_test.go
internal/storage/types/erasure_gen.go
internal/storage/types/erasure_gen_test.go
internal/storage/types/healing_gen.go
internal/storage/types/healing_gen_test.go
internal/storage/types/metadata_patch_gen.go
internal/storage/types/metadata_patch_gen_test.go
internal/storage/types/storage_datatypes_gen.go
internal/storage/types/storage_datatypes_gen_test.go
internal/storage/xl/bucket-stats_gen.go
internal/storage/xl/bucket-stats_gen_test.go
internal/storage/xl/storagemetric_string.go
pkg/bucket/lifecycle/action_string.go
pkg/mimedb/db.go
pkg/osxl/types_gen.go
pkg/smart/bindata.go
```

## Task 1 verification

- `PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s buildscripts/tests -p 'test_refactor_metrics.py' -v`: **PASS** (2 tests), after the required RED run failed because `refactor_metrics.go` was absent.
- `GOWORK=off go run buildscripts/refactor_metrics.go snapshot --root . --output /tmp/openstor-refactor-before.json`: **PASS**.
- `GOWORK=off go build ./...`: **PASS** with the build-ignored metrics command present.
