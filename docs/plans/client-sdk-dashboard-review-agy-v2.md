# Final Gate Review: `client-sdk-dashboard-v2.md`

**Reviewed plan:** `/home/duanhongyi/Sources/openstor/openstor/docs/plans/client-sdk-dashboard-v2.md`
**Previous review:** `client-sdk-dashboard-review-agy.md` (4 blockers, 4 HIGH, 3 MEDIUM)
**Verdict:** **`revise`** (10 of 11 previous findings fully resolved; 1 partial CI-ordering gap remains and 1 new blocker is introduced by the §2.2 policy-evaluation split)

---

## Previous Findings Status

Resolved cleanly in v2 (verified against source): BLOCKER-1 (`gopsutil/v3` 14-struct DTOs in `pkg/admin/health`, `sio-go` + `argon2` + `fips`/`!fips`), BLOCKER-2 (full `iampolicy` validation/canonicalization/`Merge`, dropped `json.RawMessage`, `AccountInfo.Policy`, malformed tags preserved), BLOCKER-3 + MEDIUM-1 (draft-based triple acceptance, 6 image digests, SDK pin equality, OIDC/browser gate, 3-repo `release-stage.py` matrix, validator sync), BLOCKER-4 (`migrator` E2E + `pkg/migration`), HIGH-2 (single `auth.Credentials`, direct move of `pkg/bandwidth`/`pkg/trace`, gob peer RPC tests + `notification.go`), HIGH-3 + MEDIUM-2 (shared `clienttransport` + stdlib-only `GetRootCAs`/`loadSystemRoots` in `pkg/admin`), HIGH-4 (full rename consumer list + dashboard env/cookie/data-dir contract table), MEDIUM-3 (CLI `pkg/trace`, `pkg/madmin/examples`, `test/e2e/driver`), and Q3 (`internal/dashboardapi` rename).

---

## 1. Unaddressed Previous Finding

### HIGH-1 (Partial): Step 4 CLI decoupling still breaks `openstor-cli` CI server-binary acquisition and `openstorSDK` consumers

- **Gap:** v2 §3 and §7 Step 4 delete `github.com/openstor/openstor` from `openstor-cli/go.mod` and mention updating `verify-release-boundaries.py`, `docs/compatibility.json`, and acceptance build-info checks, but omit how `openstor-cli` CI builds the OpenStor server once the Go module dependency is gone:
  1. `openstor-cli/.github/workflows/go.yml:176-180` obtains the server source directly via `openstor_source=$(go list -m -f '{{.Dir}}' github.com/openstor/openstor)` and builds `$RUNNER_TEMP/openstor` from it for `core-integration`, `test-real-protocol-ci.py`, and `test-console-integration.py`. Deleting `github.com/openstor/openstor` from `go.mod` immediately fails `go.yml` on every PR.
  2. Several CLI release/test scripts read `docs/compatibility.json["openstorSDK"]` (the server module pin) and assert `github.com/openstor/openstor` in binary build info: `buildscripts/build-release.py:72`, `test-console-integration.py:103,588`, `test-lifecycle-transition-integration.py:376`, `test-maintenance.py:59-60`, `test_console_identity.py:11,16-17`, `test_release_build.py:54`, and `test_release_promotion.py:22`.
  3. **Cross-repo sequencing edges:** In Step 1 (naming), `openstor-cli` `go.yml` compiles the pinned `openstor` module, so `openstor` must merge `--admin-address` first and `openstor-cli` must bump its `openstor` pin in the same PR as the harness rename. Between Steps 4 and 5, `openstor/buildscripts/check_package_boundaries.py:377-379` (`requireExactDirectPublicPackages: true`) will fail if run against the decoupled CLI until Step 5 updates `public-package-contract.json`.
- **Smallest fix:** In §3 / Step 4, explicitly switch `openstor-cli/.github/workflows/go.yml:176-180` from `go list -m github.com/openstor/openstor` to checking out `openstor/openstor` at `docs/compatibility.json["openstorSource"]` via `actions/checkout`, and enumerate updating all `openstorSDK` consumers (`build-release.py`, `test-console-integration.py`, `test-lifecycle-transition-integration.py`, `test-maintenance.py`, `test_console_identity.py`, `test_release_build.py`, `test_release_promotion.py`) to the SDK-only schema in that same change. Note the Step 1 `openstor`-first pin bump and the Step 4->5 `check_package_boundaries.py` transition.

---

## 2. NEW Blockers Introduced by v2

### NEW BLOCKER-1: §2.2 server policy-evaluation split leaves the condition inspection boundary and shared `pkg/bucket/policy/condition` ownership broken

- **Stdlib-only claim verified TRUE:** `go list` + source inspection of `pkg/iam/policy`, `pkg/bucket/policy/{id.go,effect.go}`, and `pkg/bucket/policy/condition` confirm that full document parsing, validation, canonicalization, `Equals`, `Clone`, and `Merge` have **zero** new external/OS dependencies—strictly Go stdlib plus existing SDK `pkg/set` and `pkg/s3utils`. Even `pkg/wildcard` (`action.go:298`, `resource.go:62`, `condition/stringlikefunc.go:53`) and `net/http` (`condition/value.go:38`) are used only in evaluation and stay server-side.
- **Why §2.2's split is a blocker as written:**
  1. **No exported condition AST/inspection contract (plus hot-path re-parse regression):** `openstor/pkg/bucket/policy/condition/func.go:24-40` defines `condition.Function` with **only unexported methods** (`evaluate`, `key`, `name`, `toMap`), and every concrete operator (`ipAddressFunc`, `dateEqualsFunc`, `numericEqualsFunc`, `binaryEqualsFunc`, `stringLikeFunc`, etc.) keeps its validated parsed values (`[]*net.IPNet`, `time.Time`, `int`, `[]byte`, `set.StringSet`) unexported. Stripping `Evaluate` in SDK `pkg/iampolicy` without specifying an exported inspection interface prevents server-side evaluation functions from evaluating `sdkiampolicy.Statement.Conditions` at all (short of re-marshaling/re-unmarshaling JSON per request). And exposing only raw strings without either exported typed/parsed condition accessors or a compiled-evaluator cache alongside `iamPolicyDocsMap` (`internal/iam/iam.go:200`) forces CIDR/RFC3339/base64/numeric re-parsing on every S3/Admin `IsAllowed` hot-path call.
  2. **Silent dual condition implementation with `openstor/pkg/bucket/policy/condition` (and `policy.{ID,Effect}`):** Today `pkg/iam/policy` shares `pkg/bucket/policy/condition` (3,077 non-test LOC: 23 operators, 50+ keys, `Value`/`ValueSet`, `GobEncode`/`GobDecode`) and `pkg/bucket/policy.{ID,Effect}` with **bucket policies** (`openstor/pkg/bucket/policy`, imported by 41 server files, plus `internal/s3api/bucket-policy.go` for `condition.Key` constants and `JWTKeys`). Moving the IAM document/condition model into `openstor-sdk/v8/pkg/iampolicy` while leaving `openstor/pkg/bucket/policy` and `pkg/bucket/policy/condition` untouched creates **two separate implementations** of all 23 condition parsers/validators and 50+ condition keys across two repos—violating v2's "no dual implementations" rule and guaranteeing drift when new condition keys are added (e.g., `S3IfMatch`, `S3ObjectLockEventHold`, `S3ObjectLockEventHoldDurationDays` in `pkg/bucket/policy/condition/key.go:71-106`).
- **Evidence:**
  - `openstor/pkg/iam/policy/{policy.go,statement.go,action.go,resource.go,constants.go}`
  - `openstor/pkg/bucket/policy/{id.go,effect.go,statement.go}`
  - `openstor/pkg/bucket/policy/condition/{func.go:24-40,208-216,ipaddressfunc.go,dateequalsfunc.go,stringlikefunc.go,value.go:33-39,key.go:71-106}`
  - `openstor/internal/iam/iam.go:200,985-1035`; `openstor/internal/s3api/bucket-policy.go:270,344-473`
- **Smallest fix:**
  1. Extract the shared, evaluation-free condition document model (23 operators, condition keys, `Value`/`ValueSet`, full validation, canonical JSON + `GobEncode`/`GobDecode`, **and exported read-only accessors** for operator name, key, and validated/typed values) plus `ID`/`Effect` into a shared SDK package (e.g., `openstor-sdk/v8/pkg/policy/condition`, or `pkg/iampolicy/condition`) imported by **both** SDK `pkg/iampolicy` **and** server `openstor/pkg/bucket/policy` (deleting the duplicate condition parser/key definitions from `openstor`).
  2. Keep one shared server-side condition evaluator (operating on the exported SDK condition entries with zero per-request re-parsing—reading exported parsed values or compiling once on policy load) used by both server IAM evaluation and server bucket-policy evaluation.

### NEW BLOCKER-2 (Compile-time API collisions in §2.1 `pkg/admin`)

- **Collision:** §2.1 moves `pkg/bandwidth` (`type Report struct`, `pkg/bandwidth/bandwidth.go:25`) and `internal/clienttransport` (`func New(...)`, `clienttransport/transport.go:77`) directly into package `pkg/admin`, which already exports `type Report struct` (`pkg/madmin/bandwidth.go:31`) and `func New(...) (*AdminClient, error)` (`pkg/madmin/api.go:100`). Both pairs fail to compile in the same Go package.
- **Smallest fix:** Specify the disambiguated names in §2.1 (e.g., `BandwidthReport`/`BandwidthDetails` or `pkg/admin/trace` + `pkg/admin/bandwidth`, and `NewTransport`/`AdminTransport` for the `clienttransport` helpers).

---

## Gate Summary

Once v2 adds: (1) `openstor-cli/.github/workflows/go.yml` checkout-based test-server build + `openstorSDK` script updates in Step 4, (2) a shared SDK condition document subpackage with exported read-only typed accessors consumed by both `pkg/iampolicy` and server `pkg/bucket/policy` plus a single server-side evaluator, and (3) symbol disambiguation for `bandwidth.Report` / `clienttransport.New` in `pkg/admin`, no blockers remain for approval.
