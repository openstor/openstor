# Embedded Console Integration Plan

Status: draft for adversarial review (agy). Not yet approved for implementation.

## 1. Decision and goal

OpenStor ships exactly one server process and one server release artifact that
contains the browser management UI. The current standalone `openstor-console`
program (in `openstor/openstor-cli`) becomes a library repository
`openstor/console`; the OpenStor server embeds it on the management listener.

User-visible result:

```sh
openstor server --address :9000 --console-address :9001 /data
# :9000 = S3 API only
# :9001 = Admin API (/openstor/admin/v3/...) + health + Console UI at /
```

One binary, one image, one certificate configuration, no second process, no
CLI `config.json` alias requirement, no separate console CA flags.

Non-goals (explicitly rejected to keep the design small):

- No UI on the S3 data listener. The S3 port keeps only S3/STS/health/metrics.
- No second storage/IAM implementation. The console keeps calling the real
  S3/Admin HTTP handlers; no direct object-layer or IAM internal calls.
- No shared sessions/preferences across distributed nodes in this change.
- No standalone `openstor-console` release artifacts after the migration
  (greenfield; no compatibility alias, no deprecation period).
- No `--console-address` rename: the flag now literally serves the console,
  so the historical name becomes correct again.
- No reverse proxy support claims beyond what the console's existing
  Host/Origin checks already enforce; proxy deployments keep the exact public
  host and are documented, not specially re-engineered here.

## 2. Target dependency graph (normative)

```text
openstor-sdk/v8            S3 client + Admin client + wire/protocol types only
   ^          ^                 ^
   |          |                 |
console    openstor-cli      openstor (server)
   ^                            |
   |                            |
   +------ openstor ------------+   (server imports console library)
```

Rules:

1. `openstor/console` imports `openstor-sdk/v8` and third-party modules only.
   It must not import `openstor/openstor` or `openstor/openstor-cli`.
2. `openstor/openstor-cli` imports `openstor-sdk/v8` only. Its
   `require github.com/openstor/openstor` line is deleted.
3. `openstor/openstor` imports `openstor/console` and `openstor-sdk/v8`.
   There is no package-level cycle because console never imports the server.
4. `openstor/openstor-kits` is unchanged. `openstor/migrator` keeps its
   existing server dependency (server-side metadata formats) and is otherwise
   untouched. `openstor/charts` and `openstor/website` are documentation /
   deployment consumers only.
5. The console library exposes one entry point, the already existing
   `console.New(console.Config) (*console.Server, error)` with
   `ServeHTTP`/`Close`/`Wait`/`Done`. The server owns listener, TLS, routing
   and lifecycle; the library never opens its own listener when embedded.

## 3. Current-state facts this plan relies on

Verified in source (commit ranges on 2026-12-28/29):

- `openstor-cli/internal/console/server.go`: `New()` requires `BaseURL` to be a
  root origin (`u.Path` must be "" or "/"); all UI/API routes are absolute
  (`/`, `/app.js`, `/api/...`). Sub-path mounting would require rewriting the
  router and `web/app.js`, so this plan mounts the console at the root of the
  management listener instead.
- `console.New` already enforces the two authentication profiles we need:
  local = HTTP loopback + `Backend` + `LoginCode`; native/OIDC = HTTPS +
  `NativeLogin`/`OIDC`, and rejects `Backend`/`LoginCode` in that profile.
  `ServeHTTP` enforces `r.TLS != nil` for native/OIDC, Host/Origin equality,
  Sec-Fetch-Site, CSP, and per-session backends.
- `cmd/openstor-console/{main,native,oidc}.go` are pure host code: flag
  parsing, listener/TLS setup, `storageclient.Config` construction, login-code
  generation, shutdown ordering (`Close` -> `Shutdown` -> `Wait`).
- The console's storage access is entirely
  `internal/storageclient` -> `openstor-sdk/v8` + `openstor/pkg/madmin`;
  nothing in `cmd/` (CLI) imports `internal/storageclient`.
- Server `internal/server/fiber_router.go` already builds two Fiber apps:
  `s3App` (S3 + dist RPC + health + metrics) and `consoleApp` (Admin + health).
  `internal/xhttp.NewServer(addrs, app *fiber.App, getCert)` currently accepts
  only a Fiber app.
- Fiber v3.8.0 ships `middleware/adaptor` with both `HTTPHandler` and
  `FiberApp`; `adaptor.HTTPHandler` buffers streamed request bodies
  (`bufferBodyStream`, bounded by `MaxRequestBodySize`), which is unacceptable
  for 5 GiB console uploads without further validation (see risk R1).
- `pkg/madmin` is already a client package but pulls in server-internal types;
  `go list` closure over `pkg/madmin`, `pkg/iam/policy`, `pkg/auth`,
  `pkg/trace` includes `internal/jwt`, `pkg/argon2`, `pkg/bandwidth`,
  `pkg/bucket/policy(+condition)`, `pkg/disk`, `pkg/net`, `pkg/smart`,
  `pkg/wildcard`, plus SDK `credentials/s3utils/set/signer`.

## 4. Phase A - SDK owns client protocol types (prerequisite)

Goal: `console` and `openstor-cli` stop importing `openstor/openstor`.

A1. Move the client protocol surface into `openstor-sdk/v8`:

| Today (`openstor/openstor`) | Target (`openstor/openstor-sdk/v8`) | Scope |
| --- | --- | --- |
| `pkg/madmin` (client + wire types) | `pkg/madmin` (same package name, new module) | Whole client package, unchanged behavior |
| `pkg/auth` `Credentials` + validation | `pkg/auth` | Wire credentials type only; JWT signing/claims helpers stay in the server |
| `pkg/iam/policy` | `pkg/iampolicy` | Policy document model, parse/validate, constants used by clients |
| `pkg/trace` | `pkg/trace` | Admin trace request/response types |
| `pkg/bandwidth`, `pkg/disk`, `pkg/net`, `pkg/smart`, `pkg/wildcard`, `pkg/bucket/policy(+condition)`, `pkg/argon2` | same package names under SDK | Only the parts required by the wire types above; measured by the `go list` closure, not by copying the whole `pkg/` tree |

Rules for A1:

- Server code switches imports to the SDK paths; no alias/shim packages are
  left behind in `openstor/openstor` for moved types.
- Server-only code (JWT issuance in `pkg/auth`, policy *evaluation* entry
  points that need server request context) stays in the server. If a moved
  package still needs `internal/jwt`, that JWT helper moves with it or the
  dependency is severed; `internal/` imports across modules are forbidden.
- Because the server already depends on the SDK, this is a one-way move, not a
  new cycle. The SDK must not gain a dependency on `openstor-kits` beyond what
  it already has.
- `go.sum` for every touched module is regenerated with an empty `GOMODCACHE`
  against the public proxy, per repository policy.

A2. CLI leftovers are localized into `openstor-cli/internal/...` (they are CLI
presentation/path helpers, not SDK protocol): `pkg/console` terminal printing,
`pkg/certs.GetRootCAs` CA loading, `pkg/wildcard`, `pkg/trie`, `pkg/words`,
`pkg/mimedb` usage (replace with `mime` plus the small explicit map the CLI
actually needs), `pkg/safe` usage in `pkg/quick`. After A1+A2,
`openstor-cli/go.mod` no longer requires `openstor/openstor`.

Acceptance for Phase A: SDK, server and CLI unit tests pass; server and CLI
binaries behave identically in the existing S3/Admin integration harnesses;
`go list -deps ./cmd/openstor-cli` contains no `openstor/openstor` package.

## 5. Phase B - `openstor/console` repository

Create `openstor/console`, module `github.com/openstor/console`, and move the
self-contained subtree from `openstor-cli`:

```text
cmd/openstor-console/        -> retained only as a development harness, or
                                deleted once the server host works (no release)
internal/console/            -> internal/console (includes web/ embed assets)
internal/consoleapi/         -> internal/consoleapi
internal/storageclient/      -> internal/storageclient
internal/oidc/               -> internal/oidc
internal/clienttransport/    -> internal/clienttransport
```

Changes inside the library are deliberately minimal:

- Imports rewritten to the new module and to SDK packages from Phase A.
- `certs.GetRootCAs` replaced by a small local CA loader (the only `pkg/certs`
  use was `cmd/openstor-console/config.go`).
- No changes to session, CSRF, OIDC, upload/archive, or capability logic.
- `web/` assets, i18n and `node buildscripts/test-console-web.js` move with it.
- The library keeps the existing `Config` surface; embedding does not require
  a new configuration abstraction.

CI for the new repository: Go tests, race tests, `test-console-web.js`, and
lint. It publishes no binaries and no image; the server is the only release
vehicle. Server `go.mod` pins it by commit pseudo-version (timestamp tags are
not valid Go module versions), and the server release manifest records the
console source commit and module checksum.

## 6. Phase C - server host integration

### 6.1 Listener and routing

Management listener only. Compose the management handler at the `net/http`
level, not inside Fiber:

```text
management listener (xhttp.Server)
  root http.Handler
    |-- /openstor/admin/... , /openstor/health/...  -> existing Fiber admin app
    |-- everything else (/, /api/*, /app.js, ...)   -> console.Server
    `-- /openstor/<anything-else>                   -> existing reserved-bucket
                                                       rejection, never console
```

- S3 listener construction is untouched.
- `internal/xhttp.NewServer` gains an `http.Handler` entry point; the Fiber
  admin app is adapted exactly once (`adaptor.FiberApp`) for the management
  listener, or the listener keeps Fiber and the console is mounted through
  `adaptor.HTTPHandler`. The choice is made by spike S1 (below), on measured
  streaming behavior, not preference.
- Startup prints `Console: <scheme>://<host>:<port>/` next to the existing
  `Admin API:` line; with the console disabled it prints only `Admin API:`.
- `TestEmbeddedWebRemovalProtocolRoutes` is rewritten: legacy `/openstor/`,
  `/openstor/webrpc`, `/openstor/upload`, `/openstor/zip`, `/openstor/login`
  stay rejected on both listeners; the new console routes are asserted
  present only on the management listener and absent on the S3 listener.

Spike S1 (P0, before committing to the routing code): prove with real tests
that the chosen adaptation preserves (a) streaming 5 GiB uploads without
whole-body buffering, (b) ranged downloads and ZIP streaming, (c) request
cancellation propagating to `console.Server`, (d) Admin streaming responses
(log/trace subscribe, profiling download). If Fiber adaptation fails any of
these, fall back to a console-dedicated listener owned by the same server
process and the same certificate configuration (`--console-ui-address`,
default `:9090`); no third process is introduced in either case.

### 6.2 Internal backend transport (no console CA flags)

The console's `storageclient` keeps using the SDK against two logical URLs,
but its transport is server-internal:

- S3 URL and Admin URL are the server's own external endpoint URLs (correct
  Host header, SigV4 scope and presigned share URLs are unchanged).
- A dedicated `http.Transport` dials only `127.0.0.1:<local listener port>`
  for these two hosts, keeping the original `Host` and, for HTTPS, the
  original TLS `ServerName`. Certificate verification stays enabled; the
  server's own certificate chain is added to the internal root pool, so
  self-signed server certificates work without `--insecure`.
- Loopback HTTP is used only when the local listener itself is plain HTTP
  (local profile). No plaintext hop exists when the server is HTTPS.
- Listener startup ordering is explicit: listeners are accepting before the
  console backend factory is used; console login is rejected until then.
- Timeouts, retries and cancellation are the existing `storageclient`
  semantics; no in-process `ResponseRecorder` buffering is introduced.

This removes `--s3-url`, `--admin-url`, `--s3-ca`, `--admin-ca`,
`--config-dir`, `--alias` and `--container-listen` from the user-facing
console configuration.

### 6.3 Server configuration surface

New flags on `openstor server` (env equivalents `OPENSTOR_CONSOLE_*`, same
`cliParentString` mechanism as existing flags; secrets via file only):

| Flag | Default | Meaning |
| --- | --- | --- |
| `--console-address` | "" (unchanged) | Management listener; also enables console UI unless `--console-ui=off` |
| `--console-certs-dir` | "" (unchanged) | Dedicated management/console TLS keypair |
| `--console-ui` | `on` when `--console-address` set | `off` = Admin-only management listener |
| `--console-auth` | `local` for loopback HTTP, otherwise required | `local`, `native`, `oidc` |
| `--console-public-url` | derived from listener | Exact browser origin; required for non-loopback/native/OIDC |
| `--console-allow-writes` | false | Existing write gate |
| `--console-allow-sharing` | false | Existing sharing gate |
| `--console-share-url` | "" | Public S3 origin for presigned links (still required for sharing) |
| `--console-data-dir` | `<config-dir>/console` | Preferences/state; must be private |
| `--console-archive-dir` | system temp | ZIP working directory |
| `--console-max-upload-size`, `--console-max-archive-size` | 1 GiB / 5 GiB | Existing limits |
| `--console-session-ttl` | 30m | OIDC session lifetime |
| `--console-oidc-issuer`, `--console-oidc-client-id`, `--console-oidc-client-secret-file`, `--console-oidc-ca` | "" | OIDC profile |

Validation (fail closed at startup):

- `local` requires a loopback HTTP management listener; it uses the server
  root credential internally and prints a one-time login code at startup.
  Binding a non-loopback HTTP listener with `local` is an error.
- `native`/`oidc` require HTTPS (server certs) and an explicit public URL;
  root/service-account login remains rejected, as today.
- Console UI on the S3 listener is not representable in configuration.
- Unknown flag combinations are errors; no silent downgrade to anonymous.

The existing dynamic configuration subsystem is not extended in this change;
console settings are process-lifetime flags, like `--console-address` today.

### 6.4 Lifecycle and distributed behavior

- Shutdown order mirrors the standalone host: `console.Close()` -> HTTP
  server `Shutdown` -> `console.Wait(ctx)` with the same 5s grace periods,
  integrated into the existing service-stop path.
- Sessions, login throttling, preferences, archives and jobs remain
  node-local in-memory/on-disk state. On multi-node/pool deployments the
  documentation requires pinning the browser to one node (or running the
  console on one designated management node); no load-balanced active-active
  console is claimed. Startup logs a warning when console is enabled in
  distributed mode.
- Resource ceilings already in the library (16 sessions, 8 API slots, 2
  downloads, 2 writers, 1 archive) are unchanged and documented as per-node.

## 7. Phase D - CLI, release, docs and acceptance

D1. `openstor-cli` removal: delete `cmd/openstor-console`,
`internal/{console,consoleapi,storageclient,oidc,clienttransport}`, the
console release-acceptance harnesses that assume a standalone binary, the
`openstor-console` entries in `buildscripts/build-release.py`,
`Dockerfile.release`, `release-stage.py`, `console_pair_evidence.py`, and the
console docs now owned by `openstor/console`. `deploy/compose.console*.yaml`
are replaced by a single server deployment example.

D2. Server release: `buildscripts/release-preflight.py` also validates the
pinned console commit (CI green, clean tree); `release-manifest.json` gains
`console_source`; `verify-release-image.sh` and `verify-s3-startup.go` add a
console smoke check (management listener serves `/` and rejects legacy web
paths; S3 listener returns 404 for `/`). SBOM/licenses include the console
module and its assets.

D3. Documentation in `openstor/website`: quickstart/docker/compose/admin/
config pages now say the console is embedded at the management listener;
`There is no embedded legacy Web UI in the server` and similar statements are
removed from current docs (historical evidence files are preserved as-is).
`AGENTS.md` in all three repositories is updated: console has its own library
repository; CLI no longer ships it; server embeds it.

D4. Acceptance matrix, run against the real server binary and image:

| Profile | Topology | Must pass |
| --- | --- | --- |
| local | loopback HTTP, single listener pair | login code, read-only default, writes opt-in, object/upload/download/rename, ZIP, settings |
| native single-TLS | one HTTPS endpoint | native IAM login, root login denied, IAM relationship mutations, self-secret rotation, version copy authorization |
| native dual-TLS | separate S3 and Admin/console endpoints with distinct CAs | same as above plus independent CA handling |
| oidc | HTTPS + Keycloak | existing browser acceptance (cookies, binding, cross-site, expiry, logout isolation) |
| negative | both listeners | legacy web routes rejected, console absent on S3 port, `--console-ui=off` serves Admin only, permission denials, disabled writes |
| streaming | all profiles | 5 GiB upload memory bound, range reads, ZIP completion/cancellation |
| distributed | 4-drive erasure and multi-node pool | console works against its own node; documented node-pinning; no cross-node session claims |

Every executed scenario records binary SHA-256 and source commits (server,
console, SDK); anything not executed is reported as "not verified".

## 8. Work breakdown and verification gates

1. S1 spike: Fiber/net-http adaptation + internal loopback transport
   streaming proof. Gate: measured results decide 6.1 routing; failure uses
   the dedicated-listener fallback.
2. Phase A SDK move (A1, A2). Gate: no `openstor/openstor` imports from CLI
   or the moved console subtree; full existing tests green.
3. Phase B repository extraction. Gate: console tests green with SDK-only
   dependencies; `go list -deps` contains no server/CLI module.
4. Phase C host integration. Gate: local + native profiles pass against the
   real binary; negative routing tests pass.
5. Phase D release/docs/acceptance. Gate: release dry run produces manifest
   with `console_source`; acceptance matrix executed; CLI release no longer
   contains console artifacts.

Each phase is independently mergeable; no phase leaves a compatibility alias
or a dual implementation behind.

## 9. Risk register for review

- R1 Fiber adaptation buffers or breaks streaming/cancellation (mitigation:
  S1 spike + dedicated-listener fallback).
- R2 Loopback transport with TLS: certificate SAN vs dial address, startup
  ordering, and accidental plaintext downgrade (mitigation: fixed dialer +
  original ServerName + internal root pool + startup validation).
- R3 Admin API and UI share an origin on the management listener: XSS or
  confused-deputy impact on Admin endpoints (mitigation: Admin stays SigV4,
  console CSP/Origin checks unchanged; reviewer must confirm or refute).
- R4 SDK move drags server-internal behavior (JWT issuance, policy
  evaluation, disk/smart collectors) into a client module (mitigation: move
  only the measured closure; sever `internal/jwt`).
- R5 Distributed deployments get inconsistent sessions/preferences
  (mitigation: explicit non-goal + node pinning + startup warning).
- R6 Root-credential `local` profile is exposed beyond loopback
  (mitigation: loopback-only validation, HTTPS-required native/OIDC).
- R7 Release coupling: server release now depends on a second repository's
  commit health (mitigation: preflight CI gate + manifest source pinning).
- R8 Hidden behavior changes from deleting the standalone console: reverse
  proxy and existing container users (mitigation: greenfield major behavior
  change documented in release notes and website; no silent fallback).

## 10. Open questions for the reviewer

1. Is root-of-management-listener mounting acceptable, or should the console
   live at a fixed sub-path (`/console/`) despite the router/JS rewrite cost?
2. Is the loopback transport preferable to a pure in-process `RoundTripper`
   after S1, given SigV4 Host semantics and streaming?
3. Does sharing one origin between Admin API and console introduce any
   concrete privilege-escalation path not covered by SigV4 + console checks?
4. Is `local` profile using the root credential acceptable for loopback-only
   development, or should embedded mode require native/OIDC always?
5. Should `--console-ui` default to on when `--console-address` is present,
   or require explicit opt-in?
