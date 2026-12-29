# Adversarial Architecture Review: `client-sdk-dashboard.md`

**Reviewed plan:** `/home/duanhongyi/Sources/openstor/openstor/docs/plans/client-sdk-dashboard.md`
**Repositories audited:** `openstor`, `openstor-cli`, `openstor-sdk`, `migrator`, `charts`, `website`, `.agents/skills/openstor-release`
**Verdict:** **`revise`**

## Executive Summary

The high-level direction—purifying Admin wire types before moving them into `openstor-sdk/v8`, decoupling `openstor-cli` from `github.com/openstor/openstor`, and hosting `openstor/dashboard` as a standalone service—is fundamentally sound and avoids the ~27k LOC / heavy-OS-dependency explosion of a naive `pkg/madmin` relocation **if** the wire boundary is actually closed.

However, source verification across the workspace reveals **four BLOCKER defects** and **four HIGH defects** that will cause compilation failures, silent IAM/session corruption, dependency-rule violations, or release-publication deadlocks if executed as written:

1. **Wire split still leaks `gopsutil/v3` (14 concrete structs directly in `pkg/madmin/health.go`) and omits `pkg/argon2` + `secure-io/sio-go` (`pkg/madmin/encrypt.go`).**
2. **Reduced `pkg/iampolicy` validation + `json.RawMessage` silently breaks Dashboard `service-account.policy` post-write verification (causing HTTP 502 `outcome_unknown` + session revocation), breaks `oc admin user policy` (`Policy.Merge`), and introduces a `null` -> empty-policy corruption hazard in `UpdateServiceAccount`.**
3. **Source-built triple acceptance (§6) breaks `release-stage.py` draft-binary hash verification (server `gen-ldflags.go` embeds runner `GOPATH`/`GOROOT`) and has no candidate GHCR image digests to certify `images.json`, while the existing `--download-drafts` model already has no publication cycle.**
4. **`openstor/migrator` directly imports `github.com/openstor/openstor/pkg/madmin` and invokes `--console-address`, contradicting §2 Rule 4 ("`openstor/migrator` are unchanged").**

---

## Dependency & Wire-Split Audit (Verification Target 1)

Measured non-test / total LOC and actual non-stdlib imports in `openstor/pkg/madmin` (`go list` + source inspection):

| Package / Dependency | Non-test LOC | Total LOC | Actual `pkg/madmin` Usage (`file:line`) | Plan §3.1 Status & Audit Verdict |
| --- | ---: | ---: | --- | --- |
| `pkg/madmin` | 4,798 | 5,000 | Target package | Moving to `openstor-sdk/v8/pkg/admin` |
| `github.com/shirou/gopsutil/v3/{cpu,disk,host,mem,process}` | external (OS collectors) | — | Direct import in `pkg/madmin/health.go:32-36`; 14 concrete structs (`health.go:77-135`) + 3 capacity helpers (`health.go:318-338`) | **OMITTED FROM §3.1 — VIOLATES §2 RULE 3 (BLOCKER-1)** |
| `pkg/argon2` + `github.com/secure-io/sio-go` (+ `sioutil`) | 627 (argon2) | 907 (argon2) | `pkg/madmin/encrypt.go:29-31,37,71-91,123,152-168`; `encrypt_nofips.go:21,26` (`pkg/argon2` has 0 other server importers; `sio-go` is not in `openstor-sdk/go.mod`) | **OMITTED FROM §3.1 (BLOCKER-1)** |
| `pkg/disk` (`Latency`, `Throughput`) | 165 (`health.go`) | 165 | `pkg/madmin/health.go:28,166-167` | Covered in §3.1 (DTO split works; avoids `directio`, `montanaflynn/stats`) |
| `pkg/net` (`Latency`, `Throughput`) | 116 (`health.go`) | 116 | `pkg/madmin/health.go:29,181-182` | Covered in §3.1; **note:** §3.1 row for `pkg/net.Host`/URL wrappers is phantom (`pkg/madmin` never uses `pkg/net.Host`) |
| `pkg/smart` (`Info` + 3 sub-structs) | 728 (246 `types.go`) | 728 | `pkg/madmin/health.go:31,144` (note `*big.Int` fields in `pkg/smart/types.go:236-245`) | Covered in §3.1 (avoids `dswarbrick/smart`) |
| `pkg/bandwidth` (`Report`, `Details`) | 28 | 28 | `pkg/madmin/bandwidth.go:27,32,52-71` (pure stdlib; **no** monitoring code here) | Plan proposes duplicating + converting; **move instead of duplicate (HIGH-2)** |
| `pkg/trace` (`Type`, `Info`, 5 sub-structs) | 91 | 91 | `pkg/madmin/service-commands.go:28,77,132` (pure stdlib; **no** tracing code here; also imported directly by `openstor-cli/cmd/admin-trace.go`) | Plan proposes duplicating + converting; **move instead of duplicate (HIGH-2, MEDIUM-3)** |
| `pkg/auth` (`Credentials`, key validators) | 306 | 487 | `pkg/madmin/user-commands.go:28,194-199,279-324,459-460`; `remote-target-commands.go:30,92,112` (all 6 methods on `Credentials` are stdlib-only; only JWT functions import `jwt`) | Splitting `Credentials` into two structs creates conversion churn across 140 server files + `BucketTarget` **(HIGH-2)** |
| `pkg/iam/policy` (+ `pkg/bucket/policy/condition` + `pkg/wildcard`) | 1,731 + 3,077 + 67 | 4,408 + 7,443 + 609 | `pkg/madmin/policy-commands.go:27,31-117`; `user-commands.go:29,51,271,331` (**zero** third-party/OS deps—stdlib + SDK `pkg/set` & `pkg/s3utils` only!) | `AccountInfo.Policy` omitted; reduced validation + `json.RawMessage` breaks dashboard & CLI **(BLOCKER-2)** |

---

## BLOCKER Findings

### BLOCKER-1: `pkg/madmin/health.go` leaks `gopsutil/v3` directly into the SDK, and `pkg/madmin/encrypt.go` omits `pkg/argon2` and `secure-io/sio-go`

- **Concrete scenario:** Executing Phase 2 and Phase 3 as specified in §3.1 strips `pkg/disk`, `pkg/net`, `pkg/smart`, `pkg/bandwidth`, `pkg/trace`, `pkg/auth`, and `pkg/iam/policy`, then moves `pkg/madmin` into `openstor-sdk/v8/pkg/admin`. Two direct dependency leaks remain:
  1. `pkg/madmin/health.go` directly imports five `github.com/shirou/gopsutil/v3/...` packages (`cpu`, `disk`, `host`, `mem`, `process`) and embeds 14 `gopsutil` structs in `SysProcess`, `ServerMemInfo`, `ServerOsInfo`, `ServerCPUInfo`, and `ServerDiskHwInfo`. Moving it pulls `gopsutil/v3` and its OS collector tree (`wmi`, `go-ole`, `plan9stats`, `perfstat`, `tklauser/go-sysconf`, `tklauser/numcpus`, `shoenig/go-m1cpu`) straight into `openstor-sdk/v8`, directly violating §2 Rule 3.
  2. `pkg/madmin/encrypt.go` and `encrypt_nofips.go` import `github.com/openstor/openstor/pkg/argon2` (627 non-test LOC + amd64 assembly, whose **sole** importer in `openstor` is `pkg/madmin/encrypt.go`) and `github.com/secure-io/sio-go` + `sioutil` (not present in `openstor-sdk/go.mod`). Moving `pkg/madmin` either fails to compile (`pkg/argon2` remains in `openstor`) or silently introduces unplanned dependencies and `//go:build fips` / `!fips` behavior into the SDK.
  3. Separately, §3.1's row for "`pkg/net.Host`/URL wrapper types used in requests" does not exist in `pkg/madmin`; the only `pkg/net` import in `pkg/madmin` is `net.Latency` and `net.Throughput`.
- **Evidence:**
  - `openstor/pkg/madmin/health.go:28-36,77-135,144,166-167,181-182,318-338`
  - `openstor/pkg/madmin/encrypt.go:29-31,37,71-91,123,152-168`
  - `openstor/pkg/madmin/encrypt_fips.go:17-24` and `openstor/pkg/madmin/encrypt_nofips.go:21,26`
  - `openstor-sdk/go.mod:7-22`
- **Smallest fix:**
  1. Add pure wire DTOs for all 14 `gopsutil/v3` structs (preserving exact JSON tags and `GetTotalCapacity`/`GetTotalFreeCapacity`/`GetTotalUsedCapacity` on `ServerDiskHwInfo`), and keep `gopsutil/v3` conversion inside `openstor/internal/adminapi/healthinfo*.go` (or a `pkg/admin/health` subpackage; see Q1).
  2. Explicitly specify the fate of `pkg/madmin/encrypt.go`: either switch `idKey` to `golang.org/x/crypto/argon2.IDKey` (already in `openstor-sdk/go.mod:18`) or relocate `pkg/argon2` to `openstor-sdk/v8/internal/argon2` (0 other server importers) if `sync.Pool` memory reuse is required for server-side `DecryptData`; explicitly approve adding `github.com/secure-io/sio-go` (pure Go AEAD stream framing, no OS deps) to `openstor-sdk/go.mod` and preserving the `fips` / `!fips` build tags.
  3. Remove the phantom `pkg/net.Host` row from §3.1.

### BLOCKER-2: `json.RawMessage` + lightweight/reduced `pkg/iampolicy` silently breaks Dashboard service-account verification, `oc admin user policy` (`Policy.Merge`), and `UpdateServiceAccount` `null`/empty-policy semantics

- **Concrete scenario:** Four concrete failures occur at actual call sites if §3.1/§3.2 is implemented as drafted:
  1. **False HTTP 502 `outcome_unknown` + forced session revocation after successful `service-account.policy` updates:** Both `nativeServiceAccountPlan.responseMatches` and `Client.IAMMutateRelationshipServiceAccount` parse both the user-submitted policy (`args.Policy`) and the server-returned policy (`result.ServiceAccount.Policy`) using `iampolicy.ParseConfig`, then assert `reflect.DeepEqual(wanted, actual)`. On the server (`internal/iam/native.go:1264-1280`), `iampolicy.ParseConfig` normalizes scalar-vs-array `Action`/`Resource`, normalizes `Condition` operator/key/value structures (`pkg/bucket/policy/condition/func.go:106-119,172-209`), and runs `dropDuplicateStatements()` (`pkg/iam/policy/policy.go:196`) before marshaling into the JWT. If SDK `pkg/iampolicy` uses a simplified condition representation or omits statement deduplication / set normalization, a valid user policy (e.g., `"Action": "s3:GetObject"` or scalar condition value `"StringEquals": {"s3:prefix": "a"}` or duplicate statement) will **commit on the server** but fail `wanted == actual` on the client—causing `executeNativeServiceAccountPlan` to return **HTTP 502 `outcome_unknown` and revoke the user's active session**.
  2. **Omitted `Policy.Merge` breaks `oc admin user policy`:** `openstor-cli/cmd/admin-user-policy.go:79-87` combines a user's comma-separated canned policies via `combinedPolicy = combinedPolicy.Merge(*policy)`. `Policy.Merge` (`pkg/iam/policy/policy.go:149-163`) requires `Statement.Clone()` and `dropDuplicateStatements()` -> `Statement.Equals` -> `Actions.Equals`, `Resources.Equals`, `Conditions.Equals`. Section 3.2 does not include `Merge`.
  3. **`json.RawMessage` `"null"` / empty-policy corruption hazard in `AddServiceAccount` / `UpdateServiceAccount` (plus omitted `AccountInfo.Policy`):** Today `UpdateServiceAccountReq.NewPolicy` is `*iampolicy.Policy`. When a client sends `{"newPolicy": null}` (no policy change), `json.Unmarshal` sets `NewPolicy = nil`; when a client sends an invalid policy, `(*iampolicy.Policy).UnmarshalJSON` rejects it with `ErrAdminConfigBadJSON`. With `json.RawMessage`, `{"newPolicy": null}` unmarshals to `json.RawMessage("null")` (`len == 4 != 0`). If the server boundary naively checks `len(req.NewPolicy) > 0` and calls `json.Unmarshal(req.NewPolicy, &p)`, Go's `encoding/json` treats `"null"` as a **no-op** returning `err == nil` and an empty `iampolicy.Policy{}`—which **passes** `Policy.Validate()` (`pkg/iam/policy/policy.go:136-146` accepts `Version: ""` and zero statements!) and **silently overwrites the service account's embedded session policy with a deny-all empty policy** (`internal/iam/iam.go:1174-1193`). Additionally, switching from `json.Unmarshal` to `iampolicy.ParseConfig` introduces `DisallowUnknownFields()`, changing existing wire acceptance; `AccountInfo.Policy` (`pkg/madmin/user-commands.go:51`, value type with no JSON tag, populated at `internal/adminapi/admin-handlers-users.go:1089-1107`) is omitted from §3.1; and existing wire-tag quirks (`UpdateServiceAccountReq.NewStatus` has typo `json:"newStatus,omityempty"` at `user-commands.go:333`, `BucketTarget.Region` has `json:"omitempty"` at `remote-target-commands.go:97`) are unaddressed.
  4. **Preflight gate bypass in Dashboard:** Four dashboard call sites validate policies via `iampolicy.ParseConfig` before making network calls or consuming single-use plans (`iam_service_accounts_plan.go:46-49`, `iam_service_accounts_mutations.go:33-36`, `iam.go:258-262`, `iam_service_creation.go:40-44`). Reducing client validation lets invalid actions/resources/condition keys pass `prepareNativeServiceAccountPlan`, consume the single-use plan, enter `beginIdentityMutation`, and fail only on the server round-trip.
- **Evidence:**
  - `openstor-cli/internal/console/iam_service_accounts_plan.go:46-49,93-97,138-145`
  - `openstor-cli/internal/storageclient/iam_service_accounts_mutations.go:33-36,142-146`
  - `openstor-cli/internal/storageclient/iam.go:258-262`; `openstor-cli/internal/storageclient/iam_service_creation.go:40-44`
  - `openstor-cli/cmd/admin-user-policy.go:79-87`; `cmd/admin-policy-add.go:141`; `cmd/admin-user-svcacct-add.go:167`; `cmd/admin-user-svcacct-set.go:94`
  - `openstor/pkg/iam/policy/policy.go:136-219`; `openstor/pkg/bucket/policy/condition/func.go:106-119,172-209`
  - `openstor/pkg/madmin/user-commands.go:51,271,331-334`; `openstor/pkg/madmin/remote-target-commands.go:97`
  - `openstor/internal/adminapi/admin-handlers-users.go:525-529,736-741,1089-1107`; `openstor/internal/iam/iam.go:1174-1193`; `openstor/internal/iam/native.go:1264-1280`
- **Smallest fix:**
  1. Keep **full** document parsing, validation, canonical marshaling, `Equals`, and `Merge` in `openstor-sdk/v8/pkg/iampolicy` (stripping only evaluation: `IsAllowed`, `Args`, `GetPoliciesFromClaims`, `Match`, `Evaluate`—see Q2; the entire document model + condition schema has zero external/OS dependencies).
  2. At the server `internal/adminapi` boundary, require a dedicated helper `parseOptionalRawPolicy(raw json.RawMessage) (*iampolicy.Policy, error)` that explicitly treats empty or whitespace-trimmed `"null"` as `nil` (unchanged), decodes non-null payloads with full `UnmarshalJSON` validation, and returns `ErrAdminConfigBadJSON` on error. Cover `AccountInfo.Policy` explicitly in §3.1 and explicitly decide whether existing malformed struct tags (`omityempty`, `Region json:"omitempty"`) are preserved verbatim or intentionally broken as greenfield wire changes (currently contradicting §3.3 "Any JSON change is a blocker").

### BLOCKER-3: §6 "source-built triple acceptance" breaks `release-stage.py` binary-hash & registry-digest certification and solves a non-existent publication cycle

- **Concrete scenario:** Section 6 item 1 proposes that `dashboard` checks out server and CLI source at the release tag, **builds server + CLI + dashboard from source**, and emits an evidence document binding "binary SHA-256 values, and image digests," which all three repos' `release-stage.py` / `publish-release.yml` verify against "the exact artifact hashes for their own repository." In the actual release infrastructure:
  1. `openstor/buildscripts/gen-ldflags.go:42-43` embeds runner-specific `os.Getenv("GOPATH")` and `os.Getenv("GOROOT")` into the server binary via `-ldflags -X`. Independently built server binaries on `dashboard`'s acceptance runner will **not** produce the same SHA-256 as the draft binary built by `openstor`'s `release.yml`, causing `release-stage.py:328` (`bytes_hashes == evidence['packagedPrograms']`) to fail closed.
  2. A source-built acceptance run has **no candidate GHCR image digests** to test or bind. Today `console_release_acceptance.py:165-248` pulls both `linux/amd64` and `linux/arm64` candidate GHCR images by digest from each draft's `release-manifest.json`, extracts the binaries from the containers, asserts byte-for-byte SHA-256 equality against the draft archives, runs container runtime checks, and writes `images.json`, which `release-stage.py:251-258` requires (`mode == 'registry-digest'`). Replacing `--download-drafts` with source builds either breaks `release-stage.py` or strips packaged-artifact and multi-arch image certification from release publication.
  3. The cited motivation ("No acceptance step depends on an already published release from another repository, so there is no publication cycle") misdiagnoses the existing model: today's `--download-drafts` flow **already** has no publication cycle because all repos create **draft** releases and push immutable version-tagged images first, acceptance downloads the **drafts**, and `publish-release.yml` only flips `--draft=false` afterward.
  4. Additionally, `release-stage.py:322-336` hardcodes a two-repository partner publication-order check (`partner_repo = ...`, `draft=repository != 'openstor/openstor'`). Moving to three repos without specifying the 3-repo publication state matrix in `release-stage.py` breaks publication of the 2nd/3rd repo with `unexpected release publication state`.
- **Evidence:**
  - `openstor/buildscripts/gen-ldflags.go:37-45`; `openstor/buildscripts/build-release.py:44-63`; `openstor-cli/buildscripts/build-release.py:55-73`
  - `openstor/buildscripts/release-stage.py:188-203,218-259,298-337` (identical copy in `openstor-cli/buildscripts/release-stage.py`)
  - `openstor-cli/buildscripts/console_release_acceptance.py:165-248,293-355`
  - `openstor-cli/.github/workflows/console-release-acceptance.yml:45-81`
- **Smallest fix:** Keep **draft-release triple acceptance** (`--download-drafts` for `openstor/openstor`, `openstor/openstor-cli`, and `openstor/dashboard` at the shared `RELEASE.*` tag) as the release gate in `dashboard`, certifying all three actual draft binaries and all 6 (3 repos × 2 arches) pushed GHCR platform images in `images.json`. Reserve source-built cross-repo runs for PR/main CI. Explicitly specify the 3-repo `release-stage.py` partner verification order (either fixed sequence `dashboard -> openstor-cli -> openstor` or `draft=None` after verifying immutable tag/asset/image equality against the accepted snapshot).

### BLOCKER-4: `openstor/migrator` directly imports `pkg/madmin` and launches the server with `--console-address`, contradicting §2 Rule 4

- **Concrete scenario:** Section 2 Rule 4 states "`openstor-kits` and `openstor/migrator` are unchanged," while §3.1/§3.3 delete `github.com/openstor/openstor/pkg/madmin` with no forwarding aliases and §5 removes `--console-address`. In reality:
  1. `migrator/test/e2e/driver/enhanced.go` directly imports `omadmin "github.com/openstor/openstor/pkg/madmin"` and uses `omadmin.New`, `omadmin.HardQuota`, and `omadmin.ServerProperties`.
  2. `migrator/test/e2e/run-e2e.sh` launches the OpenStor server with `--console-address "$CERT_HOST:$console"` (§5 mentions "migrator E2E script", directly contradicting §2 Rule 4).
  3. `openstor/pkg/migration/bucketmeta.go` (the server-owned public package consumed by `migrator/internal/{convert,transaction}` per `public-package-contract.json:27-32`) imports `pkg/madmin` (`madmin.BucketQuota`, `madmin.BucketTargets`) and must switch to `openstor-sdk/v8/pkg/admin`.
- **Evidence:**
  - `migrator/test/e2e/driver/enhanced.go:22,107-108,538,719`
  - `migrator/test/e2e/run-e2e.sh:185`
  - `openstor/pkg/migration/bucketmeta.go:34,194,207`
  - `openstor/buildscripts/public-package-contract.json:27-32`
- **Smallest fix:** Amend §2 Rule 4 to state that `openstor-kits` is unchanged while `openstor/migrator` requires two targeted test/E2E updates: Phase 1 updates `migrator/test/e2e/run-e2e.sh` to `--admin-address`, and Phase 3 updates `migrator/test/e2e/driver/enhanced.go` (+ `test/e2e/driver/go.mod`) to `openstor-sdk/v8/pkg/admin` alongside `openstor/pkg/migration/bucketmeta.go`.

---

## HIGH Findings

### HIGH-1: Phase 3/4 ordering breaks CI boundary gates (`check_package_boundaries.py`, `test_dependency_versions.py`, `verify-release-boundaries.py`)

- **Concrete scenario:** Section 7 claims "Each phase is independently mergeable," yet executing Phase 3 (delete `pkg/madmin` from `openstor`) before Phase 4 (decouple `openstor-cli`) breaks CI in both repositories:
  1. `openstor/buildscripts/check_package_boundaries.py` runs `validate_server_public_packages` and `run_cli_gate` against `buildscripts/public-package-contract.json`, which sets `requireExactDirectPublicPackages: true` on the 11 packages (`pkg/{auth,certs,console,iam/policy,madmin,mimedb,safe,trace,trie,wildcard,words}`) and compiles/tests `openstor-cli` with `-replace=github.com/openstor/openstor=<server>`. Removing `pkg/madmin` in Phase 3 before `openstor-cli` drops it fails `run_cli_gate`.
  2. `openstor/buildscripts/test_dependency_versions.py:35-39` enforces that `mint/run/core/openstor-sdk/go.mod` pins the exact same `openstor-sdk/v8` version as `openstor/go.mod`. Phase 3 bumps `openstor/go.mod` to the new SDK pseudo-version; without updating `mint/run/core/openstor-sdk/go.mod` in the same PR, `release-checks.yml` / `go.yml` fails.
  3. `openstor-cli/buildscripts/verify-release-boundaries.py` enforces (a) a hardcoded `REVIEWED_STORAGE_SDK_SOURCES` allowlist (`lines 10-14`), and (b) an exact `github.com/openstor/openstor` pin in `openstor-cli/go.mod` matching `docs/compatibility.json` (`openstorSDK`, `openstorSource`, `lines 55-63,83-86`). Likewise `console_release_acceptance.py:261-265` fails if `go version -m -json` on the CLI binary lacks `github.com/openstor/openstor`.
  4. `openstor/buildscripts/architecture-ledger.json` records baseline symbols for `globalConsoleCertsDir`, `globalOpenStorConsoleAddr`, and `setConsoleHTTPServer` (touched in Phase 1, not only Phase 3).
- **Evidence:**
  - `openstor/buildscripts/public-package-contract.json:5-17,39-53`
  - `openstor/buildscripts/check_package_boundaries.py:322-440`
  - `openstor/buildscripts/test_dependency_versions.py:35-39`; `openstor/mint/run/core/openstor-sdk/go.mod:8`
  - `openstor-cli/buildscripts/verify-release-boundaries.py:10-14,55-63,83-86`
  - `openstor-cli/buildscripts/console_release_acceptance.py:261-265`
  - `openstor/buildscripts/architecture-ledger.json:256,516,7110,8719,12209`
- **Smallest fix:** Split Phase 3 into **(3a) Additive SDK extraction** (land `pkg/admin`, `pkg/iampolicy`, `pkg/auth` in `openstor-sdk/v8`), **(3b) CLI decoupling** (migrate `openstor-cli` to SDK, localize CLI helpers, update `verify-release-boundaries.py` + `docs/compatibility.json`, remove `openstor/openstor` from `openstor-cli/go.mod`), and **(3c) Server switch & deletion** (switch `openstor` + `mint/run/core/openstor-sdk/go.mod` + `migrator/test/e2e/driver` to SDK, delete server `pkg/madmin`, and update `public-package-contract.json` + `check_package_boundaries.py` to assert zero CLI server imports).

### HIGH-2: Server boundary conversion scope is understated for `auth.Credentials` (140 files + `BucketTarget`), `encoding/gob` peer health RPCs, and unnecessary duplication of stdlib-only `pkg/bandwidth` & `pkg/trace`

- **Concrete scenario:** Section 3.1 asserts that converting ~144 `madmin` importers is "confined to the health/bandwidth/trace assembly sites and the IAM policy parsing boundary." Source inspection shows three under-scoped coupling points:
  1. **Dual `auth.Credentials` struct friction:** `madmin.BucketTarget.Credentials` (`pkg/madmin/remote-target-commands.go:92`) and `madmin.AddServiceAccountResp.Credentials` (`pkg/madmin/user-commands.go:279`) embed `auth.Credentials`. `madmin.BucketTarget` is used across 11 files in `internal/bucket` (e.g., `internal/bucket/targets.go:326` assigns `&auth.Credentials{...}`, `internal/bucket/metadata.go:100`, `metadata_gen.go`), 24 files in `internal/s3api`, `internal/server`, and `pkg/migration`, while `openstor/pkg/auth` is imported by **140 server files**. If SDK `pkg/auth.Credentials` and server `pkg/auth.Credentials` are distinct structs (with §1 prohibiting aliases), every site bridging `BucketTarget.Credentials` or service-account credentials requires explicit struct conversion. In fact, all 6 methods on `Credentials` (`String`, `IsExpired`, `IsTemp`, `IsServiceAccount`, `IsValid`, `Equal` at `pkg/auth/credentials.go:101-151`) are 100% stdlib-only—only package-level JWT helpers (`lines 236-290`) import `jwt`. There is no reason for the server to keep a second `Credentials` struct.
  2. **Peer-to-peer `encoding/gob` health RPCs:** `internal/storage/xl/peer-rest-client.go:355-432` decodes `madmin.ServerNetHealthInfo`, `ServerDrivesInfo`, `ServerCPUInfo`, `ServerDiskHwInfo`, `ServerOsInfo`, `ServerMemInfo`, and `ServerProcInfo` over inter-node **`encoding/gob`** RPCs, and `internal/adminapi/deps.go:133-141`, `internal/server/admin_wiring.go:385-440`, `internal/server/notification.go:702-860`, `internal/adminapi/healthinfo.go` (348 LOC), and `healthinfo_linux.go` (140 LOC) pass those structs end-to-end. Replacing the 14 `gopsutil` structs + `smart.Info` (`*big.Int` fields in `pkg/smart/types.go:236-245`) + `disk`/`net` `Latency`/`Throughput` requires conversion code across `healthinfo.go`, `healthinfo_linux.go`, and `notification.go`, AND every purified DTO used on peer RPCs must remain `encoding/gob`-compatible (no unregistered `interface{}`/`any` fields).
  3. **Unnecessary duplication of `pkg/bandwidth` (28 LOC) and `pkg/trace` (91 LOC):** Neither package contains server monitoring or tracing logic—both are pure stdlib wire DTOs imported by 11 and 8 server files respectively (plus `openstor-cli/cmd/admin-trace.go`). Duplicating them into `pkg/admin` and converting at `admin-handlers.go:889-893,1276`, `deps.go:142`, and `s3api/http-tracer.go` adds pure drift risk (Risk R1) for zero dependency savings.
- **Evidence:**
  - `openstor/pkg/auth/credentials.go:90-152,236-290`; `openstor/internal/bucket/targets.go:316-327`; `openstor/internal/bucket/metadata.go:98-100`
  - `openstor/internal/storage/xl/peer-rest-client.go:355-432`; `openstor/internal/adminapi/deps.go:133-142`; `openstor/internal/adminapi/healthinfo.go:36-348`; `openstor/internal/adminapi/healthinfo_linux.go:36-140`; `openstor/internal/server/notification.go:702-860`
  - `openstor/pkg/bandwidth/bandwidth.go:1-28`; `openstor/pkg/trace/trace.go:1-91`; `openstor/pkg/smart/types.go:180-246`
- **Smallest fix:**
  1. Move `Credentials` (with all 6 stdlib-only methods + validators/constants) to `openstor-sdk/v8/pkg/auth`; have the server use `sdkauth.Credentials` directly and keep only JWT signing/claims functions in server `internal/auth` (or `pkg/auth` operating on `sdkauth.Credentials`), eliminating dual-`Credentials` conversion.
  2. Move `pkg/bandwidth` and `pkg/trace` wire types directly to the SDK (delete server copies) instead of duplicating them.
  3. Add explicit `encoding/gob` round-trip tests for all purified health/SMART/perf DTOs used by `PeerRESTClient`, and account for `internal/server/notification.go` alongside `internal/adminapi/healthinfo*.go` in Phase 2.

### HIGH-3: `dashboard` still imports `github.com/openstor/openstor/pkg/certs` (`cmd/openstor-console/config.go:20`), missed in §3.4 and §4

- **Concrete scenario:** Section 3.4 localizes `pkg/certs.GetRootCAs` into `openstor-cli/internal/...`, while §4 claims that for the moved dashboard subtree "the only server imports are the client types now provided by the SDK." In reality, `openstor-cli/cmd/openstor-console/config.go:20,112` directly imports `github.com/openstor/openstor/pkg/certs` to load local CLI CA files (`certs.GetRootCAs(filepath.Join(opts.configDir, "certs", "CAs"))`). After extraction into `openstor/dashboard` without a server dependency, `cmd/dashboard/config.go` will not compile. Note that `openstor/pkg/certs` pulls `github.com/rjeczalik/notify` for server certificate hot-reload (`pkg/certs/event.go`), which neither CLI nor dashboard uses.
- **Evidence:** `openstor-cli/cmd/openstor-console/config.go:20,112`; `openstor-cli/cmd/certs.go:24,102`; `openstor/pkg/certs/ca-certs.go:1-55`.
- **Smallest fix:** Extract the ~55-line stdlib-only `GetRootCAs` directory loader (no `rjeczalik/notify`) into `internal/clienttransport` (owned by both CLI and dashboard) or into a small helper in `openstor-sdk/v8/pkg/admin`.

### HIGH-4: Naming migration blast radius (§4 & §5) misses active consumers and leaves `OPENSTOR_DASHBOARD_*` vs `OPENSTOR_CLI_*` env/cookie/data-dir contracts ambiguous

- **Concrete scenario:**
  1. **Missed CLI non-console integration harnesses & server test/doc files:** Phase 1 renames `--console-address` / `--console-certs-dir` with no fallback aliases. In addition to the files listed in §5, these active consumers pass `--console-address` / `--console-certs-dir` or reference `console` listener symbols and will break in Phase 1 if omitted:
     - `openstor-cli/buildscripts/test-core-integration.py:88-90` (core CLI S3/Admin CI, not console)
     - `openstor-cli/buildscripts/test-lifecycle-transition-integration.py:107-108`
     - `openstor-cli/buildscripts/test-console-integration.py:305-307`, `test-console-range-real.py:36-38`, `console_oidc_keycloak_acceptance.py:349,359`
     - `openstor/buildscripts/test_docker_entrypoint_compose.py:21` and `test_docker_entrypoint_help.py:50`
     - `openstor/internal/s3api/compat_test.go:84`, `compat_fiber_test.go:213`, `test-utils_test.go`; `openstor/internal/adminapi/compat_test.go:100`, `test-utils_test.go`; `openstor/internal/server/compat_test.go:562`
     - `openstor/CONTRIBUTING.md:36`, `openstor/README_zh_CN.md:34,79-98`; `openstor-cli/docs/{quickstart.md,zh_CN/quickstart.md}`; `website/content/topics/*` (23 occurrences across EN + ZH-CN); `.agents/skills/openstor-release/SKILL.md`.
     - *(Verified clean: `openstor/charts` currently has 0 occurrences of `--console-address` or `--console-certs-dir`; `charts/openstor/templates/statefulset.yaml:83-86` only sets `--address` and `--certs-dir`.)*
  2. **Undefined `OPENSTOR_DASHBOARD_*` env prefix and runtime identifiers in §4:** Section 4 declares "environment prefix `OPENSTOR_DASHBOARD_*`," yet the current binary (`openstor-cli/cmd/openstor-console/{config.go,main.go}`) reads **no** `OPENSTOR_CONSOLE_*` variables—it reads `OPENSTOR_CLI_CONFIG_DIR`, `OPENSTOR_CLI_HOST_<alias>`, `OPENSTOR_CLI_ADMIN_URL[_<alias>]`, `OPENSTOR_CLI_SHARE_URL[_<alias>]`, and `OPENSTOR_CLI_ADMIN_CA[_<alias>]`, while `deploy/compose.console.{native,oidc}.yaml` uses `OPENSTOR_CLI_*` variables. The plan never clarifies whether local-mode CLI-contract env vars remain `OPENSTOR_CLI_*` while standalone/compose vars become `OPENSTOR_DASHBOARD_*`, nor whether runtime artifacts change under greenfield rules: session cookies (`__Host-openstor_console_session`, `openstor_console_session` in `internal/console/server.go:32-33`, asserted in `console_oidc_browser_acceptance.cjs`), default data dir (`CONFIG_DIR/console-data` in `main.go:54,158` and `oidc.go:111`), archive temp prefix (`openstor-console-archive-*.zip` in `archives.go:401`), and `AppName: "openstor-console"` (`config.go:109`, `native.go:65`).
- **Evidence:**
  - `openstor-cli/buildscripts/test-core-integration.py:88-90`; `test-lifecycle-transition-integration.py:107-108`
  - `openstor/buildscripts/test_docker_entrypoint_compose.py:21`; `test_docker_entrypoint_help.py:50`
  - `openstor/internal/s3api/compat_test.go:84`; `openstor/internal/adminapi/compat_test.go:100`
  - `openstor-cli/cmd/openstor-console/config.go:51,102,107,109,111,124`; `main.go:54,91,158`; `oidc.go:111`
  - `openstor-cli/internal/console/server.go:32-33`; `internal/console/archives.go:401`
  - `charts/charts/openstor/templates/statefulset.yaml:83-86`
- **Smallest fix:** Add the complete consumer file list to §5 (updating `openstor-cli` core/lifecycle harnesses and `migrator/test/e2e/run-e2e.sh` in Phase 1), and add a compact contract table to §4 explicitly settling env vars (keep `OPENSTOR_CLI_CONFIG_DIR`/`OPENSTOR_CLI_ADMIN_*`/`OPENSTOR_CLI_SHARE_URL` for local CLI alias mode, use `OPENSTOR_DASHBOARD_*` for standalone/compose), cookie names (`openstor_dashboard_session` / `__Host-openstor_dashboard_session`), `dashboard-data`, and `AppName: "openstor-dashboard"`.

---

## MEDIUM Findings

### MEDIUM-1: Triple release acceptance omits OIDC/browser gate status, cross-repo SDK pin equality, and 3-repo validator/secret synchronization

- **Concrete scenario:**
  1. Today `console_release_acceptance.py:24,321-340` runs 6 profiles (`storage`, `settings`, `features-version-copy`, `native`, `relationship-iam`, `real-protocol`); `console_pair_evidence.py:99-136` defines `validate_oidc()` (which checks `BROWSER_CHECKS`), but `release-stage.py:239-245` never calls it. Section 6 item 1 claims the triple workflow runs "the real protocol/browser matrix" without stating whether OIDC + browser acceptance is promoted into the automated triple gate or stays external.
  2. `release-stage.py:290-296` requires the local evidence-validator script hash to match the acceptance workflow commit. Expanding to 3 repos means `openstor`, `openstor-cli`, and `dashboard` must all keep the triple validator byte-identical and provision `CONSOLE_RELEASE_TOKEN` (or renamed `RELEASE_ACCEPTANCE_TOKEN`) with cross-repo draft + Actions artifact read access across all 3 repos.
  3. Once `openstor-cli` drops `github.com/openstor/openstor`, the old `sdkPin` check in `console_release_acceptance.py:261-265` disappears; nothing in §6 enforces via `go version -m -json` that all three packaged binaries (`openstor`, `openstor-cli`, `dashboard`) were built against the **same** `github.com/openstor/openstor-sdk/v8` pseudo-version.
- **Evidence:** `openstor/buildscripts/release-stage.py:239-245,290-296`; `openstor/buildscripts/console_pair_evidence.py:10,99-136`; `openstor-cli/buildscripts/console_release_acceptance.py:24,261-265,321-340`.
- **Smallest fix:** In §6, (a) enumerate the exact required profiles in the triple acceptance workflow (explicitly marking OIDC/browser as required or external), (b) require `go version -m -json` to verify identical `openstor-sdk/v8` pseudo-version across all 3 packaged binaries, and (c) document the 3-repo validator sync and cross-repo token setup.

### MEDIUM-2: Forking `internal/clienttransport` across `openstor-cli` and `dashboard` duplicates security-critical URL/TLS/CA validation

- **Concrete scenario:** `openstor-cli/internal/clienttransport` is imported by both CLI (`cmd/admin-endpoint.go:9`, `cmd/lifecycle-target-protocol.go:13`) and dashboard (`cmd/openstor-console/{config,native,oidc}.go`, `internal/console/server.go:26`, `internal/storageclient/{client,diagnostics,iam}.go`). Keeping independent copies in two repos (§3.4 & §4) splits ownership of `ValidateAdminEndpoint`, `LoadCAFile`, and `NormalizeAdminRequest`/`NormalizeAdminResponse`, creating a security drift vector.
- **Evidence:** `openstor-cli/cmd/admin-endpoint.go:9`; `cmd/lifecycle-target-protocol.go:13`; `cmd/openstor-console/native.go:18,35,68`; `internal/storageclient/iam.go:18,75,88`.
- **Smallest fix:** Move the small stdlib-only admin transport/CA/endpoint validation helpers (plus `GetRootCAs` from HIGH-3) into `openstor-sdk/v8/pkg/admin` (single source of truth), or explicitly register `clienttransport` parity under Risk R5 with shared golden tests.

### MEDIUM-3: Minor scope omissions in §3.4 (`pkg/trace` in CLI) and Phase 3 (`pkg/madmin/examples`, `test/e2e/driver`)

- **Concrete scenario:**
  1. `openstor-cli/cmd/admin-trace.go` (and `admin-trace-stream.go`) directly imports `github.com/openstor/openstor/pkg/trace` (2 files) and switches on `trace.Storage`, `trace.OS`, `trace.HTTP`. Section 3.4 omits `pkg/trace` from the CLI migration list.
  2. Of the 144 files in `openstor` importing `pkg/madmin`, 18 are `pkg/madmin/examples/*.go` (which belong in `openstor-sdk/v8/examples/admin/` or should be removed, not rewritten inside the server) and 4 are `openstor/test/e2e/driver/*.go`.
- **Evidence:** `openstor-cli/cmd/admin-trace.go:376,400-408,447-454,565-569`; `openstor/pkg/madmin/examples/` (18 files); `openstor/test/e2e/driver/` (4 files).
- **Smallest fix:** Add CLI `pkg/trace` switch (to SDK) in §3.4, and specify moving/deleting `pkg/madmin/examples` and updating `openstor/test/e2e/driver` in Phase 3.

---

## Answers to Section 9 Review Questions (Q1–Q3)

### Q1: Should SDK Admin wire DTOs live in one `pkg/admin` package or should health/trace types have separate subpackages?

- **Recommendation:** Put `bandwidth` (2 structs, 28 LOC) and `trace` (7 structs, 91 LOC) directly in `pkg/admin` (or `pkg/admin/trace` only if you prefer keeping `trace.HTTP`/`trace.OS`/`trace.Storage` unqualified at the 8 server + 2 CLI sites), **and isolate health/hardware DTOs in a `pkg/admin/health` subpackage**.
- **Rationale:** Purifying `pkg/madmin/health.go` properly (BLOCKER-1) produces ~35 wire structs (14 `gopsutil` DTOs + 4 `SmartInfo` DTOs + `Latency`/`Throughput` + 14 cluster/node health structs), including colliding short names like `IOCountersStat` (process vs disk) and `InfoStat` (host vs CPU). Keeping those 35 structs in `pkg/admin/health` keeps `pkg/admin` clean for the vast majority of callers (`openstor-cli` and `dashboard` have zero callers of `ServerHealthInfo`).

### Q2: Is reducing client-side IAM policy validation acceptable, or is full document validation without evaluation required for dashboard UX?

- **Recommendation:** **Full document validation and canonicalization (without evaluation) is required; do NOT reduce validation.**
- **Rationale:** This is a **correctness requirement, not just UX**. As shown in BLOCKER-2, Dashboard's `service-account.policy` flow (`iam_service_accounts_plan.go:93-97`, `iam_service_accounts_mutations.go:142-146`) verifies committed server responses by comparing parsed policy structures; any normalization mismatch triggers HTTP 502 `outcome_unknown` and revokes user sessions. Additionally, `oc admin user policy` (`cmd/admin-user-policy.go:86`) requires `Policy.Merge` (`Statement.Equals` + `Conditions.Equals`). Crucially, `pkg/iam/policy` (1,731 non-test LOC) + `pkg/bucket/policy/condition` (3,077 non-test LOC) + `pkg/wildcard` (67 non-test LOC) have **zero third-party or OS dependencies**—only stdlib plus SDK's existing `pkg/set` and `pkg/s3utils`. Moving the full document/validation/canonicalization model (minus `IsAllowed`/`Args`/`Evaluate`/`Match`/`GetPoliciesFromClaims`) costs no new SDK dependencies and eliminates Risk R2 completely.

### Q3: Should the dashboard repository be named `dashboard` while retaining `internal/consoleapi`, or should that package also be renamed for consistency?

- **Recommendation:** **Rename `internal/consoleapi` to `internal/dashboardapi` (or `internal/api`) during Phase 5 extraction.**
- **Rationale:** `internal/consoleapi` is an internal package in a brand-new repository with zero external Go consumers (§2 Rule 5). Every importing file is already modified in Phase 5 to rewrite its module import path from `github.com/openstor/openstor-cli/internal/consoleapi` to `github.com/openstor/dashboard/internal/...`. Renaming it at extraction time has negligible extra cost and honors §1's greenfield naming rule instead of freezing a legacy `console` name inside a new `dashboard` repo.
