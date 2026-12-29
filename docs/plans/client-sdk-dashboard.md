# Client SDK Extraction and Independent Dashboard Plan

Status: draft for agy review. Supersedes the embedded-console line of plans
(`embedded-console*.md`), which remains on file as evaluated but not adopted.

## 1. Decision

OpenStor keeps three independent applications and one shared client library:

```text
openstor/openstor        S3 + Admin API + storage; no browser UI code
openstor/dashboard       standalone browser management service
openstor/openstor-cli    command-line client only
openstor/openstor-sdk    S3 client, Admin client, and client wire types
```

Both `openstor-cli` and `dashboard` stop depending on
`github.com/openstor/openstor`. The server keeps using the SDK as well, so all
three applications consume one client/protocol module. No process embedding,
no in-process transport, no shared listeners.

Naming is settled in this change: the web product is `dashboard`, and the
server's Admin listener flags become `--admin-address` /
`--admin-certs-dir`. Greenfield rules apply: no aliases, shims, fallback flag
names, or deprecation branches.

## 2. Target dependency graph (normative)

```text
openstor-sdk/v8
  root package (existing S3 client)
  pkg/admin        NEW: Admin API client + all Admin wire types
  pkg/iampolicy    NEW: client-side IAM policy document model (no evaluation)
  pkg/auth         NEW: wire credentials type + key validators (no JWT)
  existing pkg/{credentials,signer,s3utils,policy,...} unchanged
       ^              ^                    ^
       |              |                    |
openstor/openstor  openstor/openstor-cli  openstor/dashboard
(server internal   (CLI only; local UI    (standalone web service;
 storage/IAM code   helpers stay here)     SDK + third-party only)
 stays here)
```

Rules:

1. `openstor-cli/go.mod` and `dashboard/go.mod` contain no
   `github.com/openstor/openstor` requirement and no `replace` pointing at it.
2. `openstor/openstor` may import `openstor-sdk/v8/pkg/admin`,
   `pkg/iampolicy`, and `pkg/auth`; the SDK never imports the server.
3. The SDK gains no hardware/OS collectors (`gopsutil`, `dswarbrick/smart`,
   `directio`, `montanaflynn/stats`), no JWT issuance (`internal/jwt`,
   `golang-jwt`), no server policy evaluation engine, and no terminal/UI
   helpers.
4. `openstor-kits` and `openstor/migrator` are unchanged.
   `openstor/website` and `openstor/charts` are documentation/deployment
   consumers only.
5. `dashboard` has no Go consumers, so its timestamp release tags do not
   create a Go module versioning problem. Server/CLI/dashboard pin the SDK by
   commit pseudo-version and record it in their release manifests.

## 3. SDK extraction: wire split, not package relocation

The earlier review measured the naive `pkg/madmin` move at ~27k LOC with
heavy OS dependencies. This plan therefore changes the Admin client boundary
to pure wire types first, then moves that client.

### 3.1 `pkg/admin` (new SDK package)

Contains the existing `madmin` client behavior with a cleaner name:
`AdminClient`, endpoint/TLS/SigV4 setup, retry/error handling, and methods for
server info, storage/data usage, config, IAM users/groups/policies/service
accounts, quotas, remote targets, heal, profiling, service control, logs,
trace, bandwidth, and account info. Admin JSON field names and HTTP paths are
unchanged.

Wire types are purified as follows:

| Current server dependency | SDK `pkg/admin` representation | Server-side handling |
| --- | --- | --- |
| `disk.Latency`, `disk.Throughput`, `net.Latency`, `net.Throughput` (`health.go`) | Pure `Latency`/`Throughput` structs with identical JSON fields | Collectors stay in `pkg/disk`/`pkg/net`; admin health assembly converts to the DTOs |
| `smart.Info` | Pure `SmartInfo` DTO with identical JSON | `pkg/smart` collection stays server-side |
| `bandwidth.Report` | Pure report DTO | Monitoring stays server-side |
| `trace.Info` and trace options | Admin trace wire types | Server tracing stays server-side |
| `pkg/net.Host`/URL wrapper types used in requests | Plain string/URL wire fields with the same JSON | Parsing/validation helpers needed by clients move; server-only parsers stay |
| `auth.Credentials` | SDK `pkg/auth.Credentials` + `IsAccessKeyValid`/`IsSecretKeyValid` | JWT signing, claims and credential creation stay in server `pkg/auth` |
| `*iampolicy.Policy` in `AddServiceAccountReq`, `UpdateServiceAccountReq`, canned-policy methods | `json.RawMessage` at the HTTP boundary; convenience methods accept/return SDK `pkg/iampolicy.Policy` | `internal/adminapi` parses/validates with the server engine at the boundary |

The server does not keep deprecated `pkg/madmin` aliases. Its ~144 importing
files are rewritten to the SDK package, with conversion confined to the
health/bandwidth/trace assembly sites and the IAM policy parsing boundary.

### 3.2 `pkg/iampolicy` (new SDK package)

Client-side policy document support only:

- `Policy`, `Statement`, action/resource/condition JSON representations and
  sets sufficient for decoding, encoding, structural validation and canonical
  comparison.
- `ParseConfig`, `Validate` for client-side early feedback, and a canonical
  JSON comparison helper for dashboard/service-account update flows.
- No `IsAllowed`, no `Args`, no claims extraction, no condition evaluation.
  The server remains the authoritative policy validator and evaluator.
- Distinct from the SDK's existing `pkg/policy` (bucket policy), which stays
  untouched.

If structural validation cannot be kept identical without importing condition
evaluation code, client validation is deliberately reduced to JSON shape and
required fields; the server's acceptance decision is unchanged. Golden tests
pin the difference instead of hiding it.

### 3.3 Server boundary changes

- `internal/adminapi` converts SDK DTOs to/from server collectors and parses
  raw IAM policy JSON into `pkg/iam/policy` at the request boundary. This is
  protocol assembly, not a compatibility layer: there is one server engine
  and one client wire model.
- Golden wire fixtures (same requests/responses before and after) cover
  health/info, service-account create/update, canned policies, trace,
  bandwidth, remote targets, and account info. Any JSON change is a blocker.
- `buildscripts/public-package-contract.json` and
  `architecture-ledger.json` are updated in lockstep; removed server packages
  are actually removed, not left as forwarding packages.

### 3.4 CLI localization (not SDK material)

Move/copy into `openstor-cli/internal/...` as CLI-owned helpers: terminal
`pkg/console` printing, CA loading (`pkg/certs.GetRootCAs`), `wildcard`,
`trie`, `words`, `safe` usage in `pkg/quick`, and MIME lookup (standard
`mime` plus the small explicit map the CLI needs; do not move the 4.5k-line
`pkg/mimedb`). CLI admin commands switch to SDK `admin`, `auth`, and
`iampolicy`. `internal/clienttransport` remains in the CLI.

## 4. `openstor/dashboard` repository

Module `github.com/openstor/dashboard`; binary `dashboard`; image
`ghcr.io/openstor/dashboard`; environment prefix `OPENSTOR_DASHBOARD_*`.

```text
cmd/dashboard/             former cmd/openstor-console host (local/native/oidc)
internal/dashboard/        former internal/console HTTP server
internal/dashboard/web/    embedded index.html/app.js/i18n.js/style.css
internal/consoleapi/       unchanged domain interfaces (may keep this name)
internal/storageclient/    SDK-only storage/Admin client
internal/oidc/             OIDC login/session helpers
internal/clienttransport/  console-owned transport helpers
buildscripts/              moved console test/acceptance harnesses
docs/                      current dashboard guides
deploy/                    compose recipes
```

- The subtree moves as verified self-contained: CLI command code never
  imports `storageclient`; the only server imports are the client types now
  provided by the SDK.
- Product/user-facing naming changes to dashboard; `config.json` alias
  compatibility with the CLI remains a file-format contract, pinned by shared
  golden fixtures on both sides. Local mode still reads
  `$HOME/.openstor-cli/config.json` unless `--config-dir` is set.
- All three existing profiles remain: local loopback + one-time code,
  native IAM HTTPS, and OIDC HTTPS. There is no root-credential change and no
  reverse-proxy feature work in this plan; deployment docs may still
  terminate TLS at the dashboard directly using the existing flags.
- Dashboard release artifacts: four platform archives, checksums, licenses/
  SBOM/provenance, and linux/amd64+arm64 GHCR image. The CLI release no
  longer contains any dashboard binary or image content.
- The server's removed embedded web routes remain removed; this plan does not
  add any UI route to the server.

## 5. Server naming migration

| Old | New |
| --- | --- |
| `--console-address` | `--admin-address` |
| `--console-certs-dir` | `--admin-certs-dir` |
| `ConsoleAddr`/`ConsoleCertsDir`, `consoleAddr`, `consoleApp`, `consoleEndpoint`, `setConsoleHTTPServer`, etc. | `AdminAddr`/`AdminCertsDir`, `adminAddr`, `adminApp`, `adminEndpoint`, `setAdminHTTPServer`, etc. |
| startup `Console TLS certificates:` | `Admin TLS certificates:` |
| errors mentioning the old flags | new flag names |

Updated in the same change: `cmd/server-main.go`, `internal/server/*`,
`embedded-web-removal_test.go`, `dockerscripts/docker-entrypoint.sh` and its
tests, `docker-compose.secure.yml`, README files, migrator E2E script, CLI
integration harnesses/deploy recipes, website current docs, and chart values
where applicable. `ConsoleLogger`, `pkg/console`, and `admin:ConsoleLog`
retain their terminal-log meaning; the built-in `consoleAdmin` IAM policy is
an externally referenced policy name and is not renamed in this plan.

## 6. Release and acceptance model

The three application repositories keep immutable UTC timestamp tags. A
release train uses one tag for server, CLI and dashboard.

1. `dashboard` hosts the paired/triple acceptance workflow (the role
   `openstor-cli` plays today): for a given tag it checks out the server and
   CLI source at that tag, builds server + CLI + dashboard from source, and
   runs the real protocol/browser matrix. It emits one evidence document
   binding all three source commits, SDK commit, binary SHA-256 values, and
   image digests. No acceptance step depends on an already published release
   from another repository, so there is no publication cycle.
2. Server, CLI and dashboard `release-stage.py` / `publish-release.yml` are
   updated in lockstep to verify that evidence and the exact artifact hashes
   for their own repository. The old `packagedPrograms ==
   {'oc','console','server'}` contract and `console_pair_evidence.py` are
   replaced, not patched into a third alias.
3. Only after the new gates pass are CLI console artifacts and standalone
   console acceptance harnesses deleted. Server release-preflight remains
   offline and single-repository.
4. `verify-release-image.sh` and dashboard image checks run S3 round trips,
   Admin login flows, and dashboard browser smoke against the pushed digests.

## 7. Execution phases and gates

1. **Naming:** server admin flag rename across all consumers; existing
   S3/Admin integration and entrypoint tests green.
2. **Wire purification inside the server:** introduce DTO/raw-policy
   boundaries without moving modules; golden Admin wire fixtures prove no
   protocol change; server and CLI still build.
3. **SDK extraction:** move the purified client to SDK `pkg/admin`,
   `pkg/iampolicy`, `pkg/auth`; server imports switch; SDK has no new heavy
   dependencies; all server/SDK tests green.
4. **CLI decoupling:** switch CLI to SDK packages, localize section 3.4
   helpers, delete its `openstor/openstor` requirement; CLI unit/integration
   and `go list -deps` prove no server packages remain.
5. **Dashboard extraction:** create the repository, move the subtree and its
   tests/docs, switch to SDK, publish CI artifacts in dry-run; dashboard and
   JS/browser tests green.
6. **Release migration:** new triple acceptance and publication gates pass
   before CLI deletion; website/charts updated; final negative matrix.

Each phase is independently mergeable; no phase leaves a compatibility alias
or dual implementation.

## 8. Verification matrix

- SDK: unit/race tests, examples, Admin golden wire fixtures, no heavy
  dependency check, clean-module consumer build.
- Server: full unit/integration suites, FS/erasure/pool regressions, Admin
  health/IAM/trace/bandwidth golden responses, renamed flags and negative
  legacy-flag rejection, entrypoint/compose tests.
- CLI: command suites, real Admin/IAM/remote-target/trace integration, alias
  config golden fixtures, no-server-dependency check.
- Dashboard: existing Go/JS suites, local/native/OIDC real-server matrix
  (single/dual HTTP/TLS as applicable), IAM relationship mutations,
  conditional writes, range/version copy, ZIP/sharing, browser acceptance,
  no-server-dependency check.
- Release: triple evidence validation, archive/image byte identity, SBOM and
  license inventory, unexecuted items reported as "not verified".

## 9. Risks and review questions

- R1 DTO duplication can drift from server collectors. Mitigation: shared
  golden fixtures and boundary conversion tests; reviewer should identify any
  wire type where duplication is riskier than moving the type itself.
- R2 Reducing `iampolicy` client validation may change CLI/dashboard error
  timing. Mitigation: explicit validation contract + tests; server remains
  authoritative.
- R3 Raw-policy boundary changes Go client API shape. Accepted as a
  greenfield SDK break; reviewer should check all `madmin` policy call sites.
- R4 Three-repository release coordination. Mitigation: source-built triple
  acceptance with no published-artifact dependency.
- R5 Alias config file remains a cross-repository contract between CLI and
  dashboard. Mitigation: shared golden fixtures and explicit ownership in
  docs.
- Q1 Should SDK Admin wire DTOs live in one `pkg/admin` package (current
  choice) or should health/trace types have separate subpackages?
- Q2 Is reducing client-side IAM policy validation acceptable, or is full
  document validation without evaluation required for dashboard UX?
- Q3 Should the dashboard repository be named `dashboard` while retaining
  `internal/consoleapi` (current choice), or should that package also be
  renamed for consistency?
