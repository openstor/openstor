# Embedded Console Integration Plan v2

Status: revised after agy adversarial review of v1
(`embedded-console.md`, review: `embedded-console-review-agy.md`).
Supersedes v1. Draft, not yet approved for implementation.

## 0. What changed after review

agy returned REVISE with 6 blockers; the parent verified the load-bearing
evidence in source and accepts the following pivots:

| v1 | v2 | Blocking evidence |
| --- | --- | --- |
| Console mounted on the shared management listener | Dedicated console UI listener (`net/http.Server`) inside the server process | Fiber `adaptor` buffers bodies before auth and drops cancellation (B1); `TraceFiber` copies all request headers without redaction, so a shared origin leaks the `__Host-openstor_console_session` cookie to any `admin:ServerTrace` reader (B2, verified `internal/s3api/http-tracer.go:180-191` and `fiberRequestHeaders`) |
| New single-consumer `openstor/console` repository + Phase A SDK move of `pkg/madmin` closure | Console subtree moves into `openstor/openstor/internal/console/...`; SDK untouched | Closure is ~27k LOC with `gopsutil`, `dswarbrick/smart`, `directio`, `sio-go`, `internal/jwt`; a one-consumer library repository buys nothing and creates cross-repo release coupling (B5, B6) |
| Console UI on by default with `--console-address` | Explicit opt-in `--console-ui-address` (empty = disabled) | Default-on breaks existing Admin-only HTTP deployments (H1) |
| Startup flags reuse `cliParentString` "env equivalents" | Flags only; no claim of env sources (existing mechanism reads CLI lineage, not env) | Fact audit |
| Login code through `logStartupMessage` | Login code written to `os.Stderr` only | `logStartupMessage` broadcasts to `consoleSys` (admin log subscribers) (H2, verified `internal/server/common-main.go:148-154`) |
| S3-before-console shutdown, `local` mode IAM `Close()` semantics | Console drained before S3/Admin; `local` profile has no IAM mutations | Verified `App.Shutdown` order and `internal/console/iam.go` `defer s.Close()` (B4) |

Independent security fix spun out of the review (do regardless of this plan):
redact `Cookie`/`Set-Cookie` (and `Authorization` if not already redacted) in
`internal/s3api/http-tracer.go` for both `Trace` and `TraceFiber`, and stop
installing S3 CORS/`/crossdomain.xml` middleware on the Admin-only management
listener. These are small, separately testable changes.

## 1. Goal and non-goals

One `openstor` binary/image contains the browser management UI. The user runs
one process, configures one certificate set, and never creates a CLI alias or
a second container for the UI.

```sh
openstor server --address :9000 \
  --console-address :9001 \        # Admin API only (unchanged behavior)
  --console-ui-address :9090 \     # NEW: browser console, opt-in
  /data
```

- `:9000` S3/STS/health/metrics (unchanged)
- `:9001` Admin API + health (unchanged)
- `:9090` Console UI + its `/api/*`, root-mounted, own origin

Non-goals: no UI on the S3 or Admin listener; no second storage/IAM
implementation; no shared cross-node sessions; no standalone console release
artifacts afterwards; no SDK reorganization in this plan; no
`--console-address` rename in this plan (a separate small naming change can
still be done independently).

## 2. Target dependency graph (normative)

```text
openstor-sdk/v8        unchanged; no new dependencies, no moved packages
      ^    ^
      |    |
      |    +-----------------------------+
      |                                  |
openstor/openstor                  openstor/openstor-cli
  internal/console/...               pure CLI; keeps its existing
  internal/consoleapi/...            openstor/openstor dependency
  internal/storageclient/...         (pkg/madmin, pkg/console, ...)
  internal/oidc/...                  no console packages anymore
  internal/server (embeds console)
```

Rules:

1. `internal/console`, `internal/consoleapi`, `internal/storageclient`,
   `internal/oidc` may import only: standard library, third-party modules,
   `openstor-sdk/v8`, `openstor/pkg/madmin`, `openstor/pkg/iam/policy`,
   `openstor/pkg/auth`, and a new small `internal/consoletransport`.
   They must not import `internal/server`, `internal/s3api`,
   `internal/adminapi`, `internal/storage`, or `internal/iam`.
   This DAG rule is added to `buildscripts/architecture-ledger.json` and
   enforced by the existing `check_package_boundaries.py` CI gate.
2. Only `internal/server` wires the console into listeners, configuration and
   lifecycle. The console library never opens its own listener.
3. `openstor-cli` keeps `internal/clienttransport` (its `cmd` imports it);
   the console gets its own transport helper instead of sharing that package.
4. `openstor-kits`, `openstor-sdk`, `openstor/migrator` are untouched.
   `openstor/charts` and `openstor/website` change as deployment/docs
   consumers only.
5. CLI decoupling from `openstor/openstor` (`madmin` wire split, terminal
   helpers localization) is explicitly deferred to a separate, independent
   piece of work; it is not a prerequisite and not part of this plan.

## 3. Phase 1 - move the console subtree into the server repository

Move from `openstor/openstor-cli` to `openstor/openstor`:

```text
internal/console        -> internal/console        (includes web/ embed assets)
internal/consoleapi     -> internal/consoleapi
internal/storageclient  -> internal/storageclient
internal/oidc           -> internal/oidc
```

Plus:

- New `internal/consoletransport`: endpoint validation, CA file loading and
  `http.Transport` construction (derived from `internal/clienttransport`,
  which stays in the CLI). Adds the internal dial/TLS controls of Phase 2.
- `cmd/openstor-console` is not moved. Its host logic (three profiles) is
  reimplemented as server wiring in Phase 2, not as a second binary.
- Import paths rewritten; `pkg/certs.GetRootCAs` usage replaced by the server
  CA loader already available to `internal/server`.
- `web/` assets, i18n, and the JS behavior harness move with the package.
  User-visible strings change from "openstor-console"/"OpenStor CLI" to
  "OpenStor console"; no session/CSRF/OIDC/upload logic changes in this phase.
- Server `go.mod` gains no new module dependency (the code now lives in the
  server module); only third-party additions already used by the console are
  added. `go.sum` is regenerated with an empty `GOMODCACHE` against the proxy.

Gate: `go test ./internal/console/... ./internal/consoleapi/...
./internal/storageclient/... ./internal/oidc/...` green inside the server
repository; boundary checker proves rule 1; CLI still builds and passes tests
with the console subtree deleted (Phase 4 handles its release gates).

## 4. Phase 2 - server host integration

### 4.1 Listener and routing

- New `ConsoleUIAddr` config (`--console-ui-address`). Empty = console
  disabled; no UI code runs, no extra port, zero change to existing
  deployments.
- When set, the server creates a plain `net/http.Server` whose handler is
  `console.Server` (root-mounted, so `BaseURL` root-origin validation,
  `web/app.js` absolute `/api/...` paths and `__Host-` cookie `Path=/` all
  stay valid). No Fiber adaptor is used in either direction.
- TLS uses the existing certificate selection: `--console-certs-dir` if set,
  otherwise `--certs-dir`. There is no console-specific certificate flag.
- The S3 listener and the Admin management listener are completely untouched;
  no shared origin exists, so review blocker B2 does not apply.
- Startup prints `Console: <public-url>` on the normal startup channel (no
  secrets), and the one-time login code, if any, goes to `os.Stderr` only.
- Legacy web-route rejection tests keep passing on both existing listeners;
  new tests assert the S3 and Admin listeners never serve UI routes.

### 4.2 Internal backend transport

The embedded console still talks to the real S3/Admin HTTP handlers (single
authoritative request path), via loopback TCP:

- `storageclient.Config` gains an internal transport injection point (or the
  console constructs its transports through `internal/consoletransport`);
  `Proxy` is always nil for these transports.
- Dial target is derived from the actual bound listener address:
  wildcard bind -> `127.0.0.1:<port>` (and `[::1]:<port>` when bound to `::`),
  explicit interface bind -> that exact address. Never a hardcoded
  `127.0.0.1` regardless of configuration.
- Request `Host` and TLS `ServerName` stay the configured external endpoint
  names, so SigV4 signing and virtual-host semantics are unchanged.
  `storageclient` is forced to `Path: "on"` (`BucketLookupPath`) internally;
  external share URLs are unaffected.
- TLS verification stays on. Instead of snapshotting certificates at startup,
  the internal transport verifies the peer leaf/chain against the live
  `certs.Manager` state (`VerifyPeerCertificate`), so certificate hot-reload
  and SNI certificates keep working. `--console-s3-url` (optional) supplies
  the external S3 origin when the certificate has only DNS SANs or the public
  endpoint differs from the bind address; startup fails with a clear error if
  no usable name can be determined.
- Mixed plain-HTTP S3 with HTTPS console is rejected for `native`/`oidc`.
- The OIDC profile's STS client uses the same internal transport as
  `storageclient`; the OIDC issuer itself remains an external HTTPS dependency
  with its existing CA option.
- Listeners are bound synchronously before the console accepts logins, and
  console login is gated on `rt.iam.Initialized()`; no readiness race.

### 4.3 Configuration surface

New flags (no env-source claims; `--help` and `docker-entrypoint.sh` parsing
are updated in the same change):

| Flag | Default | Meaning |
| --- | --- | --- |
| `--console-ui-address` | "" (disabled) | Console UI listener; opt-in |
| `--console-auth` | `local` for loopback HTTP, otherwise required | `local`, `native`, `oidc` |
| `--console-public-url` | derived from listener | Exact browser origin; required for native/OIDC and non-loopback |
| `--console-s3-url` | derived | External S3 origin used for signing/TLS names when needed |
| `--console-allow-writes` | false | Existing write gate |
| `--console-allow-sharing` / `--console-share-url` | false / "" | Sharing gate and public S3 origin for presigned links |
| `--console-data-dir` | `<config-dir>/console` | Preferences/state; must be a private persistent directory |
| `--console-archive-dir` | required when archives used | ZIP working directory; startup warns/fails if the filesystem cannot hold `--console-max-archive-size` |
| `--console-max-upload-size` / `--console-max-archive-size` | 1 GiB / 5 GiB | Existing limits |
| `--console-session-ttl` | 30m | OIDC session lifetime |
| `--console-oidc-issuer` / `--console-oidc-client-id` / `--console-oidc-client-secret-file` / `--console-oidc-ca` | "" | OIDC profile |

Validation is fail-closed at startup:

- `local` is allowed only on a loopback HTTP UI listener. It uses the server
  root credential internally, prints a one-time login code to `os.Stderr`,
  refuses to start with default root credentials combined with
  `--console-allow-writes`, and disables all IAM mutations in the UI (read-only
  IAM views). This removes the v1 wedge where an `outcome_unknown` IAM result
  called `console.Server.Close()` inside the storage process.
- `native`/`oidc` require HTTPS and an explicit public URL; root and
  service-account login stay rejected. These are the only profiles allowed on
  non-loopback or container-published listeners, which also removes the v1
  `--container-listen` problem.
- In distributed mode the console is a node-local tool: startup logs a warning
  that the browser must stay pinned to this node (or that the console should
  run on one designated node). No load-balanced active-active console is
  claimed; OIDC callback state is likewise node-local.
- Console configuration is process-lifetime; the dynamic config subsystem is
  not extended.

### 4.4 Lifecycle

Startup: bind S3/Admin/UI listeners synchronously -> mark readiness -> start
serving; console login additionally waits for IAM initialization.

Shutdown order (reverses the v1 defect):

1. `console.Server.Close()` (stop new sessions, cancel session contexts)
2. UI `http.Server.Shutdown(5s)`
3. `console.Server.Wait(5s)` while S3 and Admin listeners are still serving,
   so multipart `AbortMultipartUpload` cleanup actually reaches S3
4. Admin management listener shutdown
5. S3 listener shutdown, then the existing `rt.cancel()` and remaining
   teardown

If the console's `Done()` fires (identity changed / uncertain IAM outcome),
the server closes only the UI listener and logs an error; S3/Admin keep
running and the UI requires a process restart, matching the standalone
"restart required" contract without wedging the storage service.

Resource ceilings (16 sessions, 8 API slots, 2 downloads, 2 writers, 1
archive) remain per node and are documented.

## 5. Phase 3 - CLI removal, release and documentation

CLI (`openstor/openstor-cli`):

- Delete `cmd/openstor-console`, `internal/console`,
  `internal/consoleapi`, `internal/storageclient`, `internal/oidc`.
  Keep `internal/clienttransport` (imported by `cmd`).
- Remove console artifacts from `buildscripts/build-release.py`,
  `Dockerfile.release`, `release-stage.py`, `console_pair_evidence.py` and the
  standalone-console acceptance harnesses; remove `openstor-console` from
  release archives, image and docs. Move `docs/console*.md` current guides to
  the server/website; historical evidence files stay untouched.

Server (`openstor/openstor`) release engineering:

- `.github/workflows/publish-release.yml` and `buildscripts/release-stage.py`
  are updated in the same change: the paired acceptance evidence now targets
  the server binary/image (which contains the console), not an
  `openstor-cli` archive with two programs. The previous CLI-side
  `console-release-acceptance.yml` gate is replaced by a server-side
  acceptance workflow before any CLI deletion lands, so publication never
  deadlocks.
- `release-preflight.py` stays offline/single-repo (no remote CI checks).
- `release-manifest.json` no longer needs a foreign `console_source`: console
  code is part of the server commit. SBOM/license output includes the moved
  console code and embedded web assets.
- `verify-s3-startup.go` / `verify-release-image.sh` add console smoke checks:
  UI listener serves `/`, S3/Admin listeners return no UI, legacy web paths
  stay rejected.
- `dockerscripts/docker-entrypoint.sh` recognizes every new flag;
  `docker-compose.secure.yml` keeps working with the console disabled and
  gains a commented, opt-in UI example with a real archive volume (not the
  64 MiB `/tmp` tmpfs).

Website/charts: quickstart, docker/compose, admin, config pages describe the
opt-in embedded console, its three auth profiles and node-local behavior;
statements that the server has no web UI are removed from current docs.
Charts expose the extra UI port and config only as optional values.

## 6. Acceptance matrix (real binary/image, evidence recorded)

| Profile | Must pass |
| --- | --- |
| console disabled | Existing S3/Admin/CLI suites unchanged; no new port; `docker-compose.secure.yml` starts |
| local | Loopback HTTP; login code on stderr only (assert absent from admin log stream); read-only default; object/upload/download/rename/ZIP/settings; IAM mutations disabled; default-root+writes refused |
| native single-TLS | Native IAM login, root denied, IAM relationship mutations, self-secret rotation, version-copy authorization |
| native dual-TLS | Separate S3 and Admin certs/CAs; independent CA handling; mixed HTTP-S3 + HTTPS-console rejected |
| oidc | Keycloak browser acceptance: cookies, binding, cross-site, expiry, logout isolation, STS through internal transport |
| streaming | 5 GiB upload without whole-body buffering, range reads, ZIP completion/cancel, client-disconnect cancellation |
| lifecycle | Shutdown with active multipart upload leaves no orphaned parts; UI `Done()` never stops S3/Admin; login refused before IAM ready |
| negative | Legacy web routes rejected on all listeners; UI routes absent on S3/Admin listeners; permission denials; non-loopback `local` refused; trace output contains no `Cookie`/`Set-Cookie` |
| distributed | 4-drive erasure + multi-node pool: console works against its own node; node-pinning warning logged |

Unexecuted scenarios are reported as "not verified".

## 7. Sequencing

1. Independent security fixes (trace header redaction, Admin-listener CORS
   cleanup) with focused tests.
2. Phase 1 subtree move + boundary rules (server tests green).
3. Phase 2 host integration (listener, transport, config, lifecycle) with the
   local/native profiles and streaming/lifecycle tests.
4. Phase 3 release/CLI/docs migration, ordered so server-side acceptance
   exists before CLI console artifacts are removed.
5. OIDC + distributed acceptance, website/charts updates, final negative
   matrix.

Each step is independently mergeable; no compatibility aliases or dual
implementations are left behind.

## 8. Remaining risks and open questions

- R1 (resolved by design): no Fiber adaptation anywhere; UI uses native
  `net/http`.
- R2: internal transport still has real edge cases (wildcard/IPv6 binds, DNS
  SAN, cert reload). Mitigated in 4.2 and covered by the dual-TLS and
  cert-rotation tests; a short implementation spike validates the
  `VerifyPeerCertificate` approach before the rest of Phase 2.
- R5: node-local console state is a documented limitation, not a solved
  problem; a future shared-session design is out of scope.
- R7: release gate migration ordering is the main operational risk; Phase 3
  ordering is mandatory, not optional.
- Open question 1: should `local` profile exist at all in embedded mode, or
  is `native`-only acceptable for the first release? (Current answer: keep it,
  loopback-only and IAM-read-only, for zero-setup local development.)
- Open question 2: `--console-ui-address` versus reusing `--console-address`
  for the UI and renaming the Admin listener. Current answer: dedicated new
  flag, no rename in this plan, to keep the change behavior-focused.
