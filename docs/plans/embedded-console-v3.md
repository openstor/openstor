# Embedded Console Integration Plan v3 (final candidate)

Status: incorporates both agy review rounds
(`embedded-console-review-agy.md`, `embedded-console-review-agy-v2.md`).
Supersedes `embedded-console.md` and `embedded-console-v2.md`.
Not yet approved for implementation.

## 1. Product decision

One `openstor` process and one release artifact contain the browser console.
The console is an opt-in, dedicated HTTP listener inside the server; it never
shares a listener with S3 or Admin, and it reaches storage exclusively through
the real S3/Admin HTTP handlers over loopback TCP.

```sh
openstor server --address :9000 \
  --console-address :9001 \        # Admin API only, unchanged
  --console-ui-address :9090 \     # NEW, empty = console disabled (default)
  --certs-dir /etc/openstor/certs \
  --console-public-url https://storage.example.com:9090 \
  --console-auth native \
  /data
```

- `:9000` S3/STS/health/metrics (unchanged)
- `:9001` Admin API + health (unchanged)
- `:9090` console UI + `/api/*`, root-mounted, own `net/http.Server`, no Fiber

First release supports `native` and `oidc` profiles only (HTTPS required).
The root-credential `local` profile is deferred (section 8), so no browser
ever exercises the server root credential in this change.

Non-goals: no UI on S3/Admin listeners; no second storage/IAM implementation;
no cross-node shared sessions; no standalone console binary/image afterwards;
no SDK reorganization; no `--console-address` rename; no reverse-proxy trust
model changes beyond the console's existing Host/Origin checks.

## 2. Dependency graph (normative)

```text
openstor-sdk/v8        unchanged (no moved packages, no new heavy deps)
      ^    ^
      |    +--------------------------------+
      |                                     |
openstor/openstor                     openstor/openstor-cli
  internal/console* (moved in)          pure CLI; unchanged dependency on
  internal/server (hosts console)       openstor/openstor (pkg/madmin, ...)
                                        console subtree removed in Phase 3
openstor-kits, openstor-migrator: untouched
openstor-website, openstor-charts: docs/values consumers only
```

Import rules for the moved packages (`internal/console`,
`internal/consoleapi`, `internal/storageclient`, `internal/oidc`,
`internal/consoletransport`, `internal/console/web`):

- Allowed: stdlib, third-party modules already used by the console,
  `openstor-sdk/v8`, `openstor/pkg/madmin`, `openstor/pkg/iam/policy`,
  `openstor/pkg/auth`, and each other (explicit edges: `console ->
  console/web, consoleapi, oidc, consoletransport`; `storageclient ->
  consoleapi, consoletransport`; `oidc -> sdk`).
- Forbidden: `internal/server`, `internal/s3api`, `internal/adminapi`,
  `internal/storage`, `internal/iam`. Only `internal/server` wires the
  console to listeners/config/lifecycle.
- These edges, plus the `mutableStateAllowlist` entries for console sentinel
  errors and the `//go:embed` asset variable, are added to
  `buildscripts/architecture-ledger.json` in Phase 1 so
  `check_package_boundaries.py` and `checkmutablestate.go` pass.
- `openstor-cli` keeps `internal/clienttransport` (its `cmd` imports it);
  the server gets `internal/consoletransport` instead of sharing that
  package. CLI decoupling from `openstor/openstor` is separate future work.

## 3. Phase 0 - mandatory security prerequisites

These land first, independently, and gate the console feature:

1. Redact `Cookie`, `Set-Cookie` and `Authorization` in
   `internal/s3api/http-tracer.go` (`Trace` and `TraceFiber`) **and**
   `internal/logger/message/audit/entry.go` (`ToEntry`). Console session
   cookies are host-scoped, not port-scoped (RFC 6265), so separate ports do
   not prevent leakage into trace/audit output on the same hostname.
   Tests assert these headers never appear in trace or audit entries.
2. Remove S3 CORS (`corsMiddlewareFiber`) and `/crossdomain.xml` from the
   Admin-only management listener; Admin API remains SigV4-only.

## 4. Phase 1 - copy the console subtree into the server

Copy (do **not** delete anything from `openstor-cli` yet):

```text
openstor-cli/internal/console        -> openstor/internal/console (incl. web/)
openstor-cli/internal/consoleapi     -> openstor/internal/consoleapi
openstor-cli/internal/storageclient  -> openstor/internal/storageclient
openstor-cli/internal/oidc           -> openstor/internal/oidc
+ new openstor/internal/consoletransport (endpoint validation, CA loading,
  transport construction; CLI's internal/clienttransport stays in the CLI)
```

- `cmd/openstor-console` is not copied; its host logic becomes server wiring.
- Rewrite imports; replace `pkg/certs.GetRootCAs` with the server CA loader;
  user-visible strings become "OpenStor console". Session/CSRF/OIDC/upload
  logic is unchanged except where later phases explicitly gate it.
- Add the DAG/allowlist rules of section 2 and a Node.js step running
  `node buildscripts/test-console-web.js` in `openstor/.github/workflows/go.yml`
  (the harness moves with `web/`).
- Server `go.mod` gains only third-party modules the console already uses;
  `go.sum` regenerated with empty `GOMODCACHE` against the public proxy.

Gate: moved package tests and JS harness pass in the server repo; boundary
and mutable-state checks pass; both repositories still build, test and
publish exactly as before (CLI is untouched in this phase).

## 5. Phase 2 - server host integration

### 5.1 Listener and lifecycle

- `--console-ui-address` (default empty = disabled) creates a dedicated
  `net/http.Server` whose handler is `console.Server` at root. No Fiber
  adaptation anywhere; S3/Admin listeners are untouched.
- `internal/xhttp.Server` gains synchronous `Bind()` / `Serve()` separation;
  all listeners bind before serving, and UI listener errors or console
  `Done()` never go to `rt.httpServerErrorCh` (which would shut down the
  whole storage server). Console `Done()` closes only the UI listener and
  logs an error; S3/Admin continue.
- Console login is gated on a new `iam.Sys.Ready()` flag set only after
  `loadAll()` completes (`Initialized()` currently flips earlier).
- Shutdown order: `console.Close()` -> UI `Shutdown(5s)` ->
  `console.Wait(5s)` (S3/Admin still up, so `AbortMultipartUpload` cleanup
  works) -> Admin listener -> S3 listener -> existing `rt.cancel()` teardown.
- Certificate selection: `--console-certs-dir` if set, else `--certs-dir`.
  `common-main.go` is updated so `--console-certs-dir` is valid when either
  `--console-address` **or** `--console-ui-address` is set, and `rt.rootCAs`
  is initialized before `loadConsoleTLSConfig()`.

### 5.2 Internal loopback transport

`internal/consoletransport` builds the transports used by `storageclient`
and by the OIDC profile's STS client:

- `Proxy: nil` always; `storageclient` forced to `BucketLookupPath`.
- Dial target derived from the bound listener: wildcard ->
  `127.0.0.1:<port>` (`[::1]:<port>` for `::`), explicit interface bind ->
  that address; IPv6-only hosts never produce `https://:9000` (fail startup
  with a clear error or fall back to `[::1]`).
- Request `Host` and TLS `ServerName` remain the configured external names,
  preserving SigV4 semantics. `--console-s3-url` and `--console-admin-url`
  (both optional) supply those external origins when certificates have only
  DNS SANs or the public endpoint differs from the bind address; when
  `--console-address` is empty the Admin URL is the S3 URL.
- TLS uses strict local-certificate pinning, not a startup root snapshot:
  `InsecureSkipVerify: true` plus `VerifyPeerCertificate` implemented as a
  new `certs.Manager.VerifyPeerLeaf` method that matches the peer leaf
  against the currently active certificates under the manager lock and
  checks its validity window. It never accepts arbitrary certificates and
  keeps working across certificate hot-reload and SNI changes.
- Mixed plain-HTTP S3 with HTTPS console is rejected for `native`/`oidc`.
- Listeners are accepting before any console login is possible (5.1).

### 5.3 Configuration

New flags (CLI flags only; `docker-entrypoint.sh` parsing and `--help`
updated in the same change):

| Flag | Default | Notes |
| --- | --- | --- |
| `--console-ui-address` | "" (disabled) | Opt-in UI listener |
| `--console-auth` | required when UI enabled | `native` or `oidc` in this release |
| `--console-public-url` | derived from listener | Required for non-loopback; exact browser origin |
| `--console-s3-url`, `--console-admin-url` | derived | External origins for signing/TLS names |
| `--console-allow-writes` | false | Existing write gate |
| `--console-allow-sharing`, `--console-share-url` | false / "" | Sharing gate + public S3 origin |
| `--console-data-dir` | `<config-dir>/console` | Private persistent directory |
| `--console-archive-dir` | "" = archives disabled | No silent `/tmp` fallback; `/api/capabilities` reports `archives: false` and archive endpoints return an explicit error when unset |
| `--console-max-upload-size`, `--console-max-archive-size` | 1 GiB / 5 GiB | Startup validates archive-dir capacity |
| `--console-session-ttl` | 30m | OIDC session lifetime |
| `--console-oidc-issuer`, `--console-oidc-client-id`, `--console-oidc-client-secret-file`, `--console-oidc-ca` | "" | OIDC profile |

Startup validation is fail-closed: HTTPS and explicit public URL required;
root and service-account login remain rejected; unknown combinations are
errors; distributed mode logs a node-pinning warning (console state is
node-local; no load-balanced active-active console is claimed). Console
configuration is process-lifetime; the dynamic config subsystem is not
extended.

## 6. Phase 3 - release and CLI migration (ordering is mandatory)

1. Add server-side console acceptance to `openstor/openstor` first:
   `console-release-acceptance` runs against the server binary/image and
   attests the new packaged-program set; update
   `openstor/.github/workflows/publish-release.yml` and
   `buildscripts/release-stage.py` to consume it. `release-preflight.py`
   stays offline/single-repo; no `console_source` field is needed because
   the console is part of the server commit.
2. In lockstep, define the CLI's post-migration publication contract in
   `openstor-cli/.github/workflows/publish-release.yml` and
   `buildscripts/release-stage.py` (CLI-only artifacts, or the updated
   server-paired evidence chosen in step 1), and delete the old two-program
   `packagedPrograms == {'oc','console','server'}` requirement.
3. Only after steps 1-2 are green, delete from `openstor-cli`:
   `cmd/openstor-console`, `internal/{console,consoleapi,storageclient,oidc}`,
   the standalone-console acceptance harnesses, `console_pair_evidence.py`,
   and console entries in `build-release.py`, `Dockerfile.release`,
   `release.yml`, `go.yml`, docs and deploy recipes. `internal/clienttransport`
   stays.
4. Server release checks: `verify-s3-startup.go` /
   `verify-release-image.sh` assert the UI listener serves `/`, S3/Admin
   serve no UI, legacy web paths stay rejected. SBOM/licenses include the
   moved console code and embedded assets. `docker-compose.secure.yml` keeps
   working unchanged; a commented opt-in UI example uses persistent volumes
   for data/archive directories.
5. Website/charts: current docs describe the opt-in embedded console, its
   HTTPS auth profiles and node-local behavior; remove "server has no web UI"
   statements from current docs (historical evidence files untouched);
   charts expose the optional UI port/values.

## 7. Acceptance matrix (real binary/image; evidence recorded)

| Profile | Must pass |
| --- | --- |
| disabled | Existing S3/Admin/CLI suites unchanged; no new port; secure compose starts |
| native single-TLS | Native IAM login, root denied, IAM relationship mutations, self-secret rotation, version-copy authorization |
| native dual-TLS | Separate S3/Admin certs and CAs, `--console-s3-url`/`--console-admin-url` DNS-SAN handling, mixed HTTP-S3 + HTTPS-console rejected |
| oidc | Keycloak browser acceptance (cookies, binding, cross-site, expiry, logout isolation) with STS over the internal transport |
| streaming | 5 GiB upload without whole-body buffering, range reads, ZIP completion/cancel, disconnect cancellation |
| lifecycle | Shutdown with active multipart leaves no orphans; UI `Done()` never stops S3/Admin; login refused before `iam.Ready()`; certificate rotation keeps console working |
| negative/security | Legacy web routes rejected everywhere; no UI on S3/Admin listeners; permission denials; trace and audit output contain no `Cookie`/`Set-Cookie`/`Authorization`; archive endpoints fail explicitly with empty archive dir |
| distributed | 4-drive erasure + multi-node pool: console works against its own node; node-pinning warning logged |

Unexecuted scenarios are reported as "not verified".

## 8. Deferred and open items

- `local` profile (loopback HTTP + root credential + one-time login code):
  deferred per review. If added later it requires explicit
  `--console-auth=local`, loopback-only binding, login code on `os.Stderr`
  only, refusal with default root credentials plus writes **or sharing**, and
  new `console.Config.DisableIAMWrites` / `DisableSelfSecret` gates so an
  `outcome_unknown` IAM result can never close the embedded console.
- CLI decoupling from `openstor/openstor` (madmin wire split, terminal
  helpers): independent future work, not a prerequisite.
- `--console-address` naming: unchanged in this plan; any rename to
  `--admin-address` is a separate small change.
- Cross-node console sessions/preferences: out of scope; would need a
  separate design.

## 9. Sequencing summary

Phase 0 security fixes -> Phase 1 subtree copy + DAG/CI -> Phase 2 host
integration (listener/transport/config/lifecycle) -> Phase 3 server
acceptance, then CLI publication contract, then CLI deletion -> OIDC and
distributed acceptance, docs/charts. Every step is independently mergeable;
no compatibility aliases or dual implementations remain at the end.
