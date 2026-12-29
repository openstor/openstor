# Follow-up Architecture Review: Embedded Console Integration Plan v2

Reviewed document: `openstor/docs/plans/embedded-console-v2.md`
Prior review: `openstor/docs/plans/embedded-console-review-agy.md`
Repositories verified against source: `openstor/openstor`, `openstor/openstor-cli`, `openstor/openstor-sdk`

## Verdict: **REVISE** (close to APPROVE)

v2 adopts the right core architecture: a dedicated `net/http.Server` UI listener (`--console-ui-address`, opt-in), moving the console subtree into `openstor/openstor/internal/` instead of a 27k-LOC SDK move + single-consumer repo, stderr-only login codes, and draining the console before S3/Admin shutdown.

However, source verification shows **3 blockers** (1 residual security misconception + 2 concrete implementation/release blockers) and **2 HIGHs** that must be corrected in the plan before approval. All fixes are targeted and do not require another architectural pivot.

---

## 1. Resolution Status of v1 Findings (6 Blockers + 2 HIGHs)

| v1 ID | Status in v2 | Source Verification |
| --- | --- | --- |
| **BLOCKER-1** (Fiber/net-http adaptation) | **RESOLVED** | Dedicated `net/http.Server` (§4.1) preserves `console.Server`'s `http.ResponseController`, read/write deadlines, `http.ErrAbortHandler`, and `r.Context()` (`openstor-cli/internal/console/server.go:258-262,935`), leaving `s3App`/`consoleApp` untouched (`openstor/internal/server/fiber_router.go:46-66`). |
| **BLOCKER-2** (Shared origin / `TraceFiber` cookie leak / CORS) | **PARTIALLY RESOLVED -> BLOCKER-1 below** | Separate port isolates browser **origin** (fixes `corsMiddlewareFiber`, weak CSP, `/crossdomain.xml` at `openstor/internal/s3api/fiber_app.go:58-93`). **Refuted:** v2 §4.1 claims *"no shared origin exists, so review blocker B2 does not apply."* Browser cookies (including `__Host-openstor_console_session`, `SameSite=Lax`, `openstor-cli/internal/console/native_login.go:22-28`) are **host-scoped, not port-scoped** (RFC 6265 §5.1.3/§5.4), so requests to `:9000`/`:9001` on the same hostname still send the cookie to **both** `Trace`/`TraceFiber` (`http-tracer.go:104,180-191`) **and** `audit.ToEntry` (`internal/logger/message/audit/entry.go:61-65`). |
| **BLOCKER-3** (Internal loopback TLS transport) | **PARTIALLY RESOLVED -> BLOCKER-2 below** | `Proxy: nil`, `BucketLookupPath`, bound-listener dial target, OIDC STS transport sharing, and rejecting mixed HTTP-S3/HTTPS-console are sound. **Refuted:** `VerifyPeerCertificate` against live `certs.Manager` fails as written in Go's `crypto/tls` + current `pkg/certs`; `--console-admin-url` is missing for dual-TLS DNS SANs; `loadConsoleTLSConfig()` rejects `--console-certs-dir` without `--console-address` (`common-main.go:212-214`); IPv6-only hosts produce invalid `https://:9000`. |
| **BLOCKER-4** (Lifecycle, shutdown order, `local` `Done()`) | **PARTIALLY RESOLVED -> HIGH-1 below** | Reversing shutdown order (`console.Close` -> UI `Shutdown(5s)` -> `console.Wait(5s)` -> Admin -> S3 -> `rt.cancel()`) works because `fiberRequestCtx.done` uses fasthttp's `reqCtx.Done()` (`fiber_ctx.go:69-90`), not `rt.ctx`. Closing only the UI listener on `Done()` avoids killing S3/Admin. **Remaining gaps:** `rt.iam.Initialized()` returns `true` *before* `loadAll()` completes (`internal/iam/iam.go:419-426,544-561`); `xhttp.Server` has no synchronous `Bind()` (`internal/xhttp/server.go:63-121`); `local` mode can still hit `defer s.Close()` via `POST /api/self-secret` (`settings.go:228-232`). |
| **BLOCKER-5** (Phase A SDK explosion & CLI breakage) | **PARTIALLY RESOLVED -> HIGH-2 below** | Dropping the SDK move and keeping `internal/clienttransport` in `openstor-cli` cleanly fixes the 27k-LOC explosion. Verified via `go list` that `openstor-cli` without console still directly imports the exact 11 `pkg/*` packages required by `public-package-contract.json`, and both repos already pin identical `openstor-sdk/v8` and `golang.org/x/net`. **New gaps:** `checkmutablestate.go` flags 10 mutable vars in the moved packages; intra-console DAG edges and `node buildscripts/test-console-web.js` CI coverage are omitted. |
| **BLOCKER-6** (Release pipeline deadlock) | **PARTIALLY RESOLVED -> BLOCKER-3 below** | Keeping `release-preflight.py` offline and removing foreign `console_source` are right. **New/residual blocker:** Phase 1 Gate (§3) deletes the console subtree from `openstor-cli` *before* Phase 3 updates release gates (recreating the deadlock and contradicting §7 step 4), and §5 removes console acceptance from `openstor-cli` without defining what replaces `openstor-cli/.github/workflows/publish-release.yml` + `release-stage.py`. |
| **HIGH-1** (`--console-ui=on` default, entrypoint, `/tmp`) | **MOSTLY RESOLVED -> MEDIUM-1 below** | Opt-in `--console-ui-address` (default `""`), `docker-entrypoint.sh` flag updates, and non-tmpfs archive dir guidance fix the breaking defaults. Remaining detail: empty `--console-archive-dir` currently falls back to `os.TempDir()` (`/tmp`) in `archives.go:401`. |
| **HIGH-2** (`local` root cred, `consoleSys` leak, container) | **RESOLVED (minor gap in MEDIUM-1)** | Writing login code strictly to `os.Stderr` (verified `common-main.go:153-158`), refusing default root + writes, disabling IAM mutations, and requiring `native`/`oidc` for non-loopback/containers resolve HIGH-2. Also refuse default root + `--console-allow-sharing`. |

---

## 2. Remaining & Newly Introduced Findings

### [BLOCKER-1] Same-Host Cross-Port Cookie Leakage via Both `TraceFiber` and `AuditLog`

- **Why v2's assumption is wrong:** v2 §4.1 states *"no shared origin exists, so review blocker B2 does not apply"* and §0 classifies `http-tracer.go` redaction as an *"independent security fix spun out of the review."* Under RFC 6265 §5.1.3 and §5.4, cookies—including `__Host-openstor_console_session` (`Path=/; HttpOnly; Secure; SameSite=Lax`, `openstor-cli/internal/console/native_login.go:22-28`)—are **host-scoped, not port-scoped**. When S3 (`:9000`), Admin (`:9001`), and Console UI (`:9090`) share a hostname, any top-level `GET` navigation to `:9000` or `:9001/openstor/health/live` still sends `__Host-openstor_console_session`:
  1. `Trace` (`openstor/internal/s3api/http-tracer.go:104-141`) and `TraceFiber` (`http-tracer.go:180-191,235-260`) copy `Cookie` verbatim to any `admin:ServerTrace` reader.
  2. `audit.ToEntry` (`openstor/internal/logger/message/audit/entry.go:61-65`, called by `internal/logger/audit.go:160-167`) copies all `r.Header` entries—including `Cookie`—verbatim to HTTP audit targets (no handler passes `"Cookie"` in `filterKeys`).
- **Smallest fix:** Make `Cookie`/`Set-Cookie` (and `Authorization`) redaction in **both** `internal/s3api/http-tracer.go` (`Trace` + `TraceFiber`) **and** `internal/logger/message/audit/entry.go` (`ToEntry`) a **mandatory gating prerequisite** (not an optional spin-out) before enabling `--console-ui-address`, with unit tests asserting `Cookie` never appears in trace or audit entries.

---

### [BLOCKER-2] Internal Loopback TLS Verification and Dual-TLS / Single-Port / IPv6 Endpoint Wiring

- **Concrete failures in v2 §4.2:**
  1. **`VerifyPeerCertificate` against live `certs.Manager` cannot work as written:** In Go's `crypto/tls`, `VerifyPeerCertificate` is only called *after* standard X.509 chain and hostname verification passes—unless `InsecureSkipVerify: true` is set. Today `rt.rootCAs` is a static startup snapshot (`openstor/internal/server/server-main.go:358-364`) that is never refreshed when `certs.Manager` rotates certs (`openstor/pkg/certs/certs.go:182-244`), and does **not** even contain `rt.consolePublicCerts` because `loadConsoleTLSConfig()` runs at `server-main.go:355` *before* `rt.rootCAs` is initialized at line 358 (`common-main.go:240` sees `rt.rootCAs == nil`). Additionally, `certs.Manager` (`pkg/certs/certs.go:47-60,248-338`) keeps `m.certificates` unexported with no verification/inspection method.
  2. **Missing Admin URL & `--console-certs-dir` contradiction:** v2 adds `--console-s3-url` only, leaving no `--console-admin-url` when `--console-address :9001 --console-certs-dir /admin-certs` uses a certificate with a different DNS SAN than S3 (`rt.consoleEndpoint` is `https://<localIP4[0]>:9001`, `server-main.go:300-308`). Conversely, when `--console-address` is omitted, Admin runs on the S3 listener (`fiber_router.go:46-50`, `rt.consoleEndpoint == ""`), yet `common-main.go:212-214` rejects `--console-certs-dir` with `"--console-certs-dir requires --console-address to be set"`, contradicting v2 §4.1.
  3. **IPv6-only host URL crash:** When `rt.openStorHost == ""` and `rt.localIP4` is empty (`server-main.go:147-155`), `rt.openStorEndpoint` becomes `https://:9000`, which fails `ValidateAdminEndpoint` (`openstor-cli/internal/clienttransport/transport.go:28`).
- **Smallest fix:**
  - Add a live leaf-verification method on `certs.Manager` (e.g., `VerifyPeerLeaf(rawCerts [][]byte) error` matching the peer's parsed leaf DER against currently active `m.certificates` under `m.lock.RLock()`, plus validity window check), and configure the internal loopback `tls.Config` with `InsecureSkipVerify: true` + `VerifyPeerCertificate: mgr.VerifyPeerLeaf` (strict local-cert pinning, never accepting arbitrary certs). Fix `server-main.go:355-364` so `rt.rootCAs` is initialized before `loadConsoleTLSConfig()`.
  - Specify Admin URL resolution explicitly: when `--console-address` is empty, Admin URL = S3 URL and update `common-main.go:212-214` to permit `--console-certs-dir` whenever `--console-address` **or** `--console-ui-address` is set; when `--console-address` is set, add optional `--console-admin-url` (or derive using the same DNS-SAN / bound-address fallback, falling back to `[::1]` on IPv6-only hosts).

---

### [BLOCKER-3] Phase 1 Gate Contradicts Release Sequencing & Leaves `openstor-cli` Unpublishable

- **Concrete failures in v2 §3 & §5:**
  1. **Phase 1 premature deletion deadlocks releases:** §3 Gate states *"CLI still builds and passes tests with the console subtree deleted (Phase 4 handles its release gates)"* (note: v2 has Phases 1–3, no Phase 4). Deleting the console subtree from `openstor-cli` in Phase 1 immediately breaks `openstor-cli/.github/workflows/go.yml:175` (`go build ... ./cmd/openstor-console`), `openstor-cli/.github/workflows/release.yml:81`, and `console-release-acceptance.yml` **before** Phase 3 updates `openstor/openstor/.github/workflows/publish-release.yml` and `buildscripts/release-stage.py:21,237-300`. This directly contradicts §7 step 4 (*"ordered so server-side acceptance exists before CLI console artifacts are removed"*).
  2. **`openstor-cli` publication gate is left broken:** `openstor-cli/.github/workflows/publish-release.yml:10-63` and `openstor-cli/buildscripts/release-stage.py:18-24,193-300` enforce the **same** paired `console-release-acceptance.yml` attestation (`packagedPrograms == {'oc', 'console', 'server'}`). v2 §5 deletes `console_pair_evidence.py` and the standalone console acceptance harnesses from `openstor-cli` without specifying the replacement publication contract for `openstor-cli` releases.
- **Smallest fix:**
  - Change Phase 1 to **copy** the console subtree into `openstor/openstor` while leaving `openstor-cli` completely untouched until Phase 3 (fixing the "Phase 4" typo).
  - In Phase 3, explicitly specify both repos' post-migration `publish-release.yml` and `release-stage.py` contracts (e.g., server-side acceptance attests `{'server'}` or `{'oc', 'server'}` if still paired, and `openstor-cli` switches to CLI-only or updated server-paired acceptance in lockstep before deleting `cmd/openstor-console`).

---

### [HIGH-1] Lifecycle Details: `rt.iam.Initialized()` Race, `xhttp.Server` Synchronous Bind, and `local` `/api/self-secret`

- **Evidence:**
  1. `openstor/internal/iam/iam.go:542-578,419-426`: `Sys.Init()` calls `sys.InitStore(objAPI)` at line 544—immediately flipping `sys.Initialized()` to `true`—**before** `sys.store.loadAll(ctx, sys)` runs at line 561 (which retries in a loop on distributed erasure). Gating console logins on `rt.iam.Initialized()` still allows premature `401 invalid_credentials` on startup.
  2. `openstor/internal/xhttp/server.go:63-121`: `Server.Start()` calls `newHTTPListener(addrs)` internally and blocks in `App.Listener(...)`; `server-main.go:84,289-315` uses an unbuffered `rt.httpServerErrorCh = make(chan error)` consumed once in `signals.go:24`. Synchronous bind-before-serve requires splitting `Bind()`/`Serve()` on `xhttp.Server`, and UI listener errors/Done must **not** be sent to `rt.httpServerErrorCh` (which triggers full server `Shutdown` in `signals.go:24-29`).
  3. `openstor-cli/internal/console/settings.go:200-247`: in `local` mode (`s.nativeLogin == nil`), `POST /api/self-secret` still executes `defer s.Close()` at line 232 on any `outcome_unknown` / transport error, closing `Done()` and killing the UI listener. Furthermore, `console.Config` (`server.go:53-71`), `serveIAM` (`iam.go:33-53`), and `/api/capabilities` (`server.go:445`) currently have no knob to disable IAM mutations when `AllowWrites: true` in `local` mode.
- **Smallest fix:** Add an atomic `ready` flag set after `loadAll()` succeeds in `iam.Sys` (`Ready() bool`); split `xhttp.Server.Bind()` / `Serve()` and isolate UI listener errors/`Done()` from `rt.httpServerErrorCh`; add explicit `DisableIAMWrites` and `DisableSelfSecret` fields to `console.Config` (gating `POST /api/iam/actions`, `POST /api/self-secret`, and `/api/capabilities` `iamWritesAllowed`).

---

### [HIGH-2] Boundary Checker Mutable-State Failure, Intra-Console DAG Rules, and Missing JS CI Job

- **Evidence:**
  1. Running `go run ./buildscripts/checkmutablestate.go` against the moved packages reports **10 package-level mutable variables** (`internal/console`: `errUnknownIdentityScope`, `errOIDCSession`, `errBusy`; `internal/console/web`: `assets` (`//go:embed`); `internal/oidc`: `ErrConfiguration`, `ErrProtocol`, `ErrLogin`, `ErrUnavailable`, `ErrRefresh`, `ErrBusy`). Because `openstor/buildscripts/check_package_boundaries.py:488-493` scans all of `internal/` against `architecture-ledger.json`, Phase 1 will fail CI unless these are allowlisted (or sentinel errors/embed vars handled explicitly).
  2. `openstor/buildscripts/architecture-ledger.json` DAG rules for `internal/{console,consoleapi,storageclient,oidc,consoletransport}` must explicitly allow their inter-package edges (`console` -> `console/web`, `consoleapi`, `oidc`, `consoletransport`; `storageclient` -> `consoleapi`, `consoletransport`), not only `pkg/{madmin,iam/policy,auth}` and `internal/consoletransport` as worded in v2 §2 rule 1.
  3. `openstor-cli/.github/workflows/go.yml:60-61` runs `node buildscripts/test-console-web.js` (88 DOM/fetch regression groups; `test-console-web.js:12` resolves `../internal/console/web`) and `test_console_*.py`, whereas `openstor/.github/workflows/go.yml` has no Node.js / JS test step.
- **Smallest fix:** Add the exact `architecture-ledger.json` DAG rules (including intra-console edges) and `mutableStateAllowlist` updates to Phase 1, and add a CI step in `openstor/.github/workflows/go.yml` running `node buildscripts/test-console-web.js`.

---

### [MEDIUM-1] `--console-archive-dir` Empty Fallback & Default-Root Sharing Guardrail

- **Evidence:** `openstor-cli/internal/console/archives.go:401` calls `os.CreateTemp(s.archiveDir, ...)`, which silently falls back to `os.TempDir()` (`/tmp`—a 64 MiB tmpfs in `openstor/docker-compose.secure.yml:19`) when `s.archiveDir == ""`. And while v2 §4.3 refuses default root credentials with `--console-allow-writes`, it does not refuse them with `--console-allow-sharing`.
- **Smallest fix:** When `--console-archive-dir` is empty, disable archive creation in `console.Config` (returning `archives: false` in `/api/capabilities` and 501/403 on archive endpoints) instead of letting `os.CreateTemp` write to `/tmp`; refuse `local` + default root credentials with `--console-allow-sharing` as well as `--console-allow-writes`; mount a persistent volume for `--console-data-dir` (not `/tmp`) in the commented `docker-compose.secure.yml` example.

---

## 3. Answers to Section 8 Open Questions

1. **Should `local` profile exist in embedded mode, or is `native`-only acceptable for the first release?**
   - **Recommend `native` + `oidc` only for the first embedded release** (defer `local` unless single-node local dev feedback demands it). Unlike standalone `openstor-console` (which can use a least-privilege CLI alias), embedded `local` binds the server's **root credential** (`rt.activeCred`, unconditional `IsOwner: true`), cannot work in containers (non-loopback bind), and introduces bespoke server-only gates (`DisableIAMWrites`, `DisableSelfSecret`, `os.Stderr` code printing, default-cred checks). Shipping `native` + `oidc` first eliminates root-credential browser exposure and shrinks Phase 2. If `local` is kept for local-dev ergonomics, keep v2's guardrails plus the `DisableSelfSecret` and default-root-sharing fixes above, and require explicit `--console-auth=local` rather than auto-selecting it on loopback HTTP.

2. **`--console-ui-address` versus reusing `--console-address` for the UI and renaming the Admin listener?**
   - **Keep `--console-ui-address` (dedicated new flag, no rename in this plan).** `--console-address` is already established as the Admin API listener in `cmd/server-main.go:38-52`, `docker-compose.secure.yml:5`, `dockerscripts/docker-entrypoint.sh:91`, and entrypoint tests (`test_docker_entrypoint_compose.py:21`, `test_docker_entrypoint_help.py:50`). Repurposing it would break existing Admin-only deployments and silently expose a browser surface on upgrade. Additive `--console-ui-address` keeps upgrades fail-closed and 100% backward compatible; any future Admin flag rename can be handled separately with a deprecation alias.
