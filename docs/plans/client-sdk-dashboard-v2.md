# Client SDK Extraction and Independent Dashboard Plan v2

Status: revised after agy review (`client-sdk-dashboard-review-agy.md`).
Supersedes `client-sdk-dashboard.md`. Embedded-console plans remain rejected.
Draft for final gate review, not yet approved for implementation.

## 1. Decision and target graph

Three independent applications, one shared client module:

```text
openstor-sdk/v8
  existing S3 client and helpers (unchanged)
  pkg/admin         Admin client + Admin wire types (bandwidth/trace included)
  pkg/admin/health  health/hardware wire DTOs only
  pkg/iampolicy     full IAM policy document model, validation, canonical
                    comparison and Merge; NO authorization evaluation
  pkg/auth          Credentials + key validators; NO JWT issuance
       ^              ^                    ^
openstor/openstor  openstor/openstor-cli  openstor/dashboard
```

- CLI and dashboard have no `openstor/openstor` requirement or replace.
- The SDK never imports the server and gains no `gopsutil`, `smart`,
  `directio`, `stats`, `golang-jwt`, terminal/UI, or collector code.
- `openstor-kits` is unchanged. `openstor/migrator` needs two targeted
  updates: its E2E script follows the Admin flag rename, and
  `test/e2e/driver` plus server `pkg/migration/bucketmeta.go` switch to SDK
  `pkg/admin`. `website`/`charts` are docs/deployment consumers.
- Web product: `dashboard` (repo `openstor/dashboard`, binary `dashboard`,
  image `ghcr.io/openstor/dashboard`). Server Admin flags become
  `--admin-address` / `--admin-certs-dir`, with no aliases or fallbacks.

## 2. SDK wire extraction (exact scope)

### 2.1 `pkg/admin` and `pkg/admin/health`

Move the existing `madmin` client behavior (AdminClient, endpoint/TLS/SigV4,
errors/retries, all current Admin operations) to `pkg/admin`. HTTP paths and
JSON field names remain identical.

- `pkg/bandwidth` (28 LOC) and `pkg/trace` (91 LOC) are already pure stdlib
  wire types: move them into `pkg/admin`, delete server copies, and switch
  server/CLI imports. Do not duplicate/convert them.
- `pkg/admin/health` contains pure DTOs for every health/hardware struct:
  the 14 directly embedded `gopsutil/v3` structs, `smart.Info` and its
  sub-structs (including `*big.Int` fields), disk/network
  `Latency`/`Throughput`, and the cluster/node health structs. JSON tags and
  capacity helper methods are preserved. Hardware/OS collectors stay in the
  server; conversion lives in `internal/adminapi/healthinfo*.go` and
  `internal/server/notification.go`.
- All health DTOs used by peer RPCs get explicit `encoding/gob` round-trip
  tests (`internal/storage/xl/peer-rest-client.go` uses gob, not only JSON).
- `pkg/auth.Credentials` moves once, with all six stdlib-only methods and key
  validators. The server uses `sdkauth.Credentials` directly (no second
  struct); only JWT signing/claims helpers remain server-side and operate on
  that type. This avoids conversion churn across `BucketTarget`,
  service-account responses and ~140 server files.
- `pkg/madmin/encrypt.go` is handled explicitly, not omitted: preserve the
  `fips`/`!fips` behavior and approve `secure-io/sio-go` as an SDK dependency
  (pure Go, no OS collectors). Replace `pkg/argon2` with
  `golang.org/x/crypto/argon2.IDKey` if golden ciphertext tests prove exact
  compatibility; otherwise move that package to SDK `internal/argon2` (its
  only server importer is the Admin encryption client).
- The small security-critical helpers currently in
  `internal/clienttransport` (admin endpoint validation, CA file loading,
  admin request/response normalization) and the ~55-line stdlib-only
  `GetRootCAs` loader move to `pkg/admin` as one shared implementation. CLI
  and dashboard both use it; no forked validation copies. Server certificate
  hot-reload (`rjeczalik/notify`) does not move.
- `pkg/madmin/examples` move to `openstor-sdk/examples/admin` (or are removed
  if redundant); `openstor/test/e2e/driver` switches to SDK imports.

### 2.2 `pkg/iampolicy`: full document model, no evaluation

Move the complete document representation and semantics required by clients:
`Policy`, `Statement`, actions/resources/conditions representations, parsing
with strict unknown-field handling, full structural validation, canonical
marshaling/normalization (including scalar-vs-array and duplicate statement
handling), `Equals`, `Clone`, and `Merge`.

Explicitly excluded: `IsAllowed`, `Args`, claims extraction, and condition
`Evaluate`/request matching. These remain server-side. The measured document
model + condition schema is stdlib-only (plus SDK `set`/`s3utils`), so this
does not reintroduce heavy dependencies.

This is a correctness requirement, not UX polish: dashboard compares parsed
service-account policies after writes (`iam_service_accounts_plan.go`,
`iam_service_accounts_mutations.go`), and CLI `admin user policy` calls
`Policy.Merge`. Reduced validation would cause false `outcome_unknown`
responses/session revocation and broken canned-policy merging.

Admin request/response fields keep using `*iampolicy.Policy` (the SDK type);
the v1 `json.RawMessage` proposal is dropped, eliminating the `null` ->
empty-policy hazard and preserving current wire behavior, including
`AccountInfo.Policy`. Existing malformed tags (`newStatus,omityempty`,
`Region json:"omitempty"`) are preserved verbatim in this migration and
covered by golden fixtures; cleaning them would be a separate protocol
decision.

Server evaluation code is reorganized to operate on the SDK document type
(functions/wrappers in the server policy package), not by keeping a duplicate
`Policy` struct or a forwarding alias. All 66 server importing files and the
Admin IAM boundary are updated accordingly, with authorization behavior tests
unchanged.

## 3. CLI decoupling

- Switch all Admin commands to SDK `pkg/admin`, `pkg/auth`, `pkg/iampolicy`
  (including `admin-trace*` types and shared transport helpers).
- Localize CLI-only helpers under `openstor-cli/internal`: terminal
  `pkg/console` printing, wildcard/trie/words, `safe` usage in `pkg/quick`,
  and MIME lookup via standard `mime` plus the small map the CLI needs. Do
  not move `pkg/mimedb` or terminal helpers into the SDK.
- Delete `github.com/openstor/openstor` from `openstor-cli/go.mod` and update
  `buildscripts/verify-release-boundaries.py`, `docs/compatibility.json`, and
  acceptance build-info checks to the new SDK-only identity.
- Gate: `go list -deps ./cmd/openstor-cli` contains no server package; CLI
  command and real Admin/IAM/trace/remote-target integration suites pass.

## 4. `openstor/dashboard` repository

```text
cmd/dashboard/              former cmd/openstor-console host
internal/dashboard/         former internal/console HTTP server
internal/dashboard/web/     embedded UI assets
internal/dashboardapi/      former internal/consoleapi (renamed at extraction)
internal/storageclient/     SDK-only storage/Admin client
internal/oidc/              OIDC helpers
buildscripts/               dashboard test and acceptance harnesses
docs/, deploy/              current guides and compose recipes
```

All local/native/OIDC profiles and existing session/CSRF/upload/archive
behavior remain. No server UI routes are added and no embedded-console work
is revived. Local alias mode keeps the CLI `config.json` file-format
contract, pinned by golden fixtures in both repositories.

Runtime naming contract (explicit, tested):

| Item | Value |
| --- | --- |
| Local CLI alias compatibility env | Keep `OPENSTOR_CLI_CONFIG_DIR`, `OPENSTOR_CLI_ADMIN_*`, `OPENSTOR_CLI_SHARE_URL[_alias]` for reading existing CLI alias configuration |
| Standalone dashboard deployment env | `OPENSTOR_DASHBOARD_*` for dashboard-owned settings and compose recipes |
| Session cookies | `openstor_dashboard_session`, `__Host-openstor_dashboard_session` (browser acceptance updated) |
| Default data dir | `<config-dir>/dashboard-data` |
| Archive temp prefix | `openstor-dashboard-archive-*.zip` |
| SDK AppName | `openstor-dashboard` |

Release artifacts: four platform archives, checksums, licenses/SBOM/
provenance, and linux/amd64+arm64 GHCR image. CLI releases no longer contain
dashboard binaries or image content.

## 5. Admin listener naming migration (full consumer list)

Rename `--console-address` -> `--admin-address` and
`--console-certs-dir` -> `--admin-certs-dir`, plus Go symbols
(`ConsoleAddr`/`consoleApp`/`consoleEndpoint`/`setConsoleHTTPServer` etc.) and
startup/error strings. Update in the same phase:

- server `cmd/server-main.go`, `internal/server/*`, compat/test-utils in
  `internal/{server,s3api,adminapi}`, `embedded-web-removal_test.go`,
  `architecture-ledger.json` symbol baselines;
- `dockerscripts/docker-entrypoint.sh`, `test_docker_entrypoint_*.py`,
  `docker-compose.secure.yml`, README/README_zh_CN/CONTRIBUTING;
- CLI harnesses: `test-core-integration.py`,
  `test-lifecycle-transition-integration.py`, `test-console-integration.py`,
  `test-console-range-real.py`, `console_oidc_keycloak_acceptance.py`, and
  quickstart/deploy docs;
- `migrator/test/e2e/run-e2e.sh`;
- website current EN/ZH-CN topics and release engineering docs.
- Charts have no current occurrences (verified); only new optional docs are
  needed. `ConsoleLogger`, `pkg/console`, `admin:ConsoleLog`, and the
  externally referenced `consoleAdmin` IAM policy keep their names.

## 6. Release acceptance: draft-based triple gate

The v1 source-built certification is dropped. Server `gen-ldflags.go` embeds
runner GOPATH/GOROOT, so independently built binaries cannot certify draft
artifact hashes, and source builds cannot certify pushed multi-arch image
digests.

1. Server, CLI and dashboard first create **draft** releases and push
   immutable version-tagged images for the shared `RELEASE.*` tag, as today.
2. Dashboard hosts the triple acceptance workflow using the existing
   `--download-drafts` model for all three repositories. It verifies the
   actual draft binaries and all 6 platform images (3 repos x amd64/arm64),
   checks archive/image byte identity, and runs the required profiles:
   `storage`, `settings`, `features-version-copy`, `native`,
   `relationship-iam`, `real-protocol`, plus an explicit decision recorded in
   evidence for the OIDC/browser profile (required gate, not silently
   omitted).
3. Evidence binds all three source commits, the identical SDK pseudo-version
   (verified with `go version -m -json` on all three binaries), binary hashes
   and image digests. All three repos keep the evidence validator
   byte-identical and provision the cross-repo draft/artifact read token.
4. `release-stage.py` in all three repos is rewritten for the three-repo
   publication state matrix (fixed order `dashboard -> openstor-cli ->
   openstor`, or an equivalent explicit matrix), replacing the current
   two-repo partner check. Old `packagedPrograms == {'oc','console','server'}`
   evidence and `console_pair_evidence.py` are removed only after this gate
   passes.

Source-built cross-repo runs remain PR/main CI only; publication certifies
the actual draft artifacts.

## 7. Execution order (CI-safe)

1. **Naming:** section 5 across every listed consumer.
2. **Server-internal wire purification:** DTO/health/auth/policy reorganizing
   without deleting packages yet; golden JSON + gob tests pass; include
   `internal/adminapi/healthinfo*`, `internal/server/notification.go`, and
   peer RPC tests.
3. **Additive SDK extraction:** land `pkg/admin`, `pkg/admin/health`,
   `pkg/iampolicy`, `pkg/auth`, examples and shared transport helpers in the
   SDK; SDK dependency audit and tests pass.
4. **CLI decoupling:** section 3, including release-boundary/compatibility
   metadata. CLI no longer requires the server.
5. **Server switch and deletion:** switch server, `pkg/migration`,
   `test/e2e/driver`, migrator E2E driver, and `mint/run/core/openstor-sdk/go.mod`
   to the new SDK; delete server `pkg/madmin` and moved wire packages; update
   `public-package-contract.json`, `architecture-ledger.json`,
   `check_package_boundaries.py`, `test_dependency_versions.py`, and
   `verify-release-boundaries.py` in the same change. This order keeps the
   CLI gate green.
6. **Dashboard extraction:** section 4; SDK-only dependency check, Go/JS and
   real-server browser suites green.
7. **Triple release gate:** section 6 passes before any CLI console artifact
   is deleted; then remove CLI `cmd/openstor-console`, its console subtree,
   standalone acceptance and release references. Website/charts follow.

No phase leaves forwarding aliases or dual implementations.

## 8. Verification matrix

- SDK: unit/race/examples; Admin JSON golden fixtures; gob health DTO
  round-trips; encryption golden ciphertext and fips builds; no heavy
  dependency check; clean consumer build.
- Server: full unit/integration suites; FS/erasure/pool; Admin health/IAM/
  trace/bandwidth golden responses; policy authorization behavior unchanged;
  renamed flags + old-flag rejection; entrypoint/compose; migrator real E2E.
- CLI: commands and real Admin/IAM/trace/remote-target integration; alias
  golden fixtures; no-server-dependency check.
- Dashboard: Go/JS suites; local/native/OIDC real-server matrix; service
  account policy post-write equality and Merge behavior; IAM relationship
  mutations; conditional writes; range/version copy; ZIP/sharing; browser
  acceptance with new cookie names; no-server-dependency check.
- Release: triple draft evidence, six image identities, SDK pin equality,
  validator sync, publication state matrix; unexecuted items are "not
  verified".

## 9. Remaining risks

- R1 Health DTO duplication vs collector structs: accepted only with JSON +
  gob golden tests; no other DTO duplication is allowed where a stdlib-only
  type can be moved directly.
- R2 Policy evaluation split must not change authorization behavior: server
  policy tests and Admin IAM integration are the gate.
- R3 Three-repository validator/token coordination is operational work and
  must be rehearsed in a dry-run release before deletion of the old gate.
- R4 CLI alias config remains a cross-repository file contract; golden
  fixtures and documented ownership are mandatory.
