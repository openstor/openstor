# Adversarial Architecture Review: Embedded Console Integration Plan

Reviewed document: `openstor/docs/plans/embedded-console.md`
Repositories inspected: `openstor/openstor`, `openstor/openstor-cli`, `openstor/openstor-sdk` (plus Fiber `v3.8.0` and `fasthttp v1.84.0` in module cache)

## Verdict: **REVISE**

The product goal—shipping one `openstor` binary/image with an integrated browser console and no separate CLI `config.json`—is sound. The proposed architecture **must not be approved for implementation as written**. It contains six concrete blockers backed by source evidence:

1. **Both Fiber/net-http adaptation directions in §6.1 fail** on unauthenticated OOM DoS (20.5 PiB `BodyLimit`), streaming upload/download integrity, and Admin stream cancellation (R1).
2. **Sharing one origin between Admin/Health and Console enables concrete session hijacking**: `consoleApp`'s `TraceFiber` broadcasts `Cookie: __Host-openstor_console_session` verbatim to any `admin:ServerTrace` user on top-level `GET /openstor/health/live` navigations, and `consoleApp` ships permissive credentialed CORS (`*` + `AllowCredentials: true`) (R3).
3. **The loopback TLS transport in §6.2 breaks** on IPv6-only/interface-bound listeners, DNS-SAN-only certificates (the server has no external S3 hostname flag), certificate hot-reload (`certs.Manager`), `HTTP_PROXY` inheritance, OIDC STS, and requires API changes to `storageclient.Config` (R2).
4. **Embedded lifecycle & shutdown ordering are broken**: `local`-mode `console.Server.Close()` permanently wedges the console (or kills the server), and `App.Shutdown` cancels `rt.ctx` and stops S3 *before* console cleanup can run `AbortMultipartUpload`.
5. **Phase A is severely under-scoped and self-inflicted**: moving `pkg/madmin` + closure drags ~27.2k LOC and OS/hardware deps (`gopsutil/v3`, `dswarbrick/smart`, `directio`, `sio-go`, `golang-jwt`) into `openstor-sdk/v8`, collides with existing `openstor-sdk/v8/pkg/policy`, breaks `public-package-contract.json`, and §7 D1 deletes `internal/clienttransport` which `openstor-cli/cmd` imports (R4).
6. **Defaults and release gates break existing deployments and publication**: `--console-ui=on` by default breaks `docker-compose.secure.yml` and HTTP management listeners; `openstor/openstor`'s own `publish-release.yml` / `release-stage.py` deadlocks when `openstor-console` is removed from `openstor-cli` (R7).

**Core structural pivots required before approval:**
1. **Run the console on its own dedicated `net/http.Server` listener** inside the `openstor` process (promoting §6.1's fallback to the primary design). This eliminates R1 (zero Fiber adaptation) and R3 (strict origin isolation) in one stroke.
2. **Drop the separate single-consumer `openstor/console` repo** (move the console subtree into `openstor/openstor/internal/` guarded by the existing `buildscripts/check_package_boundaries.py` DAG checker), eliminating both the 27k-LOC Phase A SDK explosion and R7 cross-repo release coupling.
3. **Make `--console-ui` opt-in** (not silently on whenever `--console-address` is set), fix shutdown ordering + transport/TLS wiring, and migrate release acceptance into `openstor/openstor`.

---

## 1. Factual Claim Audit (Plan §3 & Dependency Claims)

| Plan claim | Reality in source | Evidence |
| --- | --- | --- |
| §3 bullet 4: "The console's storage access is entirely `internal/storageclient` -> `openstor-sdk/v8` + `openstor/pkg/madmin`; nothing in `cmd/` (CLI) imports `internal/storageclient`." | **Partially false.** `internal/console` directly imports `openstor/pkg/iam/policy`; `internal/storageclient` also imports `openstor/pkg/iam/policy` (and `pkg/auth` in tests); `cmd/openstor-console/config.go` imports `openstor/pkg/certs`. While `cmd/` does not import `internal/storageclient`, **`openstor-cli/cmd` directly imports `internal/clienttransport`**, which §5/§7 D1 propose moving out and deleting from `openstor-cli`. | `openstor-cli/internal/console/iam_service_accounts_plan.go:14`; `openstor-cli/internal/storageclient/iam.go:22`; `iam_service_accounts_mutations.go:17`; `iam_service_creation.go:14`; `iam_test.go:17`; `openstor-cli/cmd/admin-endpoint.go:9`; `openstor-cli/cmd/lifecycle-target-protocol.go:13` |
| §3 bullet 6: "`adaptor.HTTPHandler` buffers streamed request bodies (`bufferBodyStream`, bounded by `MaxRequestBodySize`)" | **Incomplete / misleading for both directions.** `NewFiberApp()` sets `BodyLimit: int(requestMaxBodySize)` where `requestMaxBodySize = 5 TiB * 4098 + 64 MiB ≈ 20.5 PiB`—not a safe cap. Furthermore, **`adaptor.FiberApp` also buffers the entire request body into heap RAM up to `BodyLimit` (20.5 PiB)** before invoking `consoleApp`, bypasses `HeaderReceived`, and strips `r.Context()` cancellation. | `openstor/internal/s3api/fiber_app.go:123,128`; `generic-handlers.go:43`; `utils.go:94`; `streaming-signature-v4.go:190`; `fiber/v3@v3.8.0/middleware/adaptor/adaptor.go:530,577,1207,1245-1290,1353-1365` |
| §3 bullet 7 & §4 A1: Phase A closure lists only `openstor/openstor` packages + SDK `credentials/s3utils/set/signer` and claims "only the parts required by the wire types" | **Omits heavy external/OS dependencies already directly imported by `pkg/madmin` and its closure**: `gopsutil/v3/{cpu,disk,host,mem,process}`, `secure-io/sio-go`, `dswarbrick/smart/{drivedb,ioctl,scsi,utils}` (+ `unsafe`), `ncw/directio`, `montanaflynn/stats`, `golang-jwt/jwt/v5`, `json-iterator/go`. Also omits that `openstor-sdk/v8` already contains `pkg/policy`. | `openstor/pkg/madmin/health.go:28-36`; `encrypt.go:29-31`; `openstor/pkg/disk/health.go:24-25,52`; `openstor/pkg/smart/types.go`; `openstor/internal/jwt/parser.go:31-32`; `openstor-sdk/pkg/policy/bucket-policy.go` |
| §2 Rule 4 & §4 A1: "no alias/shim packages are left behind"; "`openstor/migrator` ... is otherwise untouched" | **Contradicts existing boundary contracts.** `buildscripts/check_package_boundaries.py` enforces `requireExactDirectPublicPackages: true` against `buildscripts/public-package-contract.json` (which lists `pkg/{auth,certs,console,iam/policy,madmin,mimedb,safe,trace,trie,wildcard,words}`) and runs a `cliGate`. Deleting moved packages breaks CI immediately unless contracts are rewritten in lockstep. | `openstor/buildscripts/public-package-contract.json:5-17,51-53`; `openstor/buildscripts/check_package_boundaries.py:390-397` |
| §5: "The library keeps the existing `Config` surface" / "Changes inside the library are deliberately minimal" | **Contradicted by §6.2.** `storageclient.Config` has no custom transport or dialer field; `storageclient.New` unconditionally calls `clienttransport.New(cfg.RootCAs)` (which uses `Proxy: http.ProxyFromEnvironment` and default `net.Dialer`). Also, `console` hardcodes `"openstor-console"` and `"OpenStor CLI"` in error responses and `index.html`. | `openstor-cli/internal/storageclient/client.go:25-29,80-86`; `openstor-cli/internal/clienttransport/transport.go:82-96`; `openstor-cli/internal/console/server.go:286,677`; `web/index.html:32-46` |
| §6.3: "env equivalents `OPENSTOR_CONSOLE_*`, same `cliParentString` mechanism as existing flags" | **False.** `cliParentString` walks `urfave/cli/v3` command lineage for CLI flags only; it does not read environment variables, and `--console-address` / `--console-certs-dir` have no `EnvVars` sources today. | `openstor/cmd/cli-support.go:39-41`; `openstor/cmd/server-main.go:31-52,133-140` |
| §7 D2: "`buildscripts/release-preflight.py` also validates the pinned console commit (CI green, clean tree)" | **Contradicts script design.** `release-preflight.py` is explicitly an offline, read-only local Git validator ("requires only Python 3 and Git... never fetches... or claims that remote CI has passed"), and runs in `openstor` CI on a single-repo tag checkout. | `openstor/buildscripts/release-preflight.py:1-5,39-61` |

---

## 2. Findings

### [BLOCKER-1] R1: Both Fiber/net-http Adaptation Directions Fail Security & Streaming Invariants

- **Concrete scenarios:**
  1. **Direction A (`net/http.Server` -> `adaptor.FiberApp(consoleApp)`):**
     - *Unauthenticated OOM DoS:* `NewFiberApp()` configures `BodyLimit: int(requestMaxBodySize)` ≈ **20.5 PiB**. `adaptor.FiberApp` caches `maxBodySize := int64(app.Config().BodyLimit)` and reads the entire request body into a Go `[]byte` slice in heap RAM *before* invoking `app.Handler()(fctx)`—bypassing both `app.Server().HeaderReceived = s3.configurationRequestConfig` (32 KiB / 4 KiB caps) and SigV4 authentication. Any unauthenticated `POST /openstor/admin/v3/self-credentials` with a 2 GiB body OOM-kills the storage server. Furthermore, `configurationReadDeadlineFiber` calls `c.RequestCtx().Conn().SetReadDeadline(...)`, which is a no-op on `adaptor`'s `noopConn`.
     - *Broken Admin streaming cancellation & shutdown hang:* `adaptor.FiberApp` replaces `r.Context()` with `context.WithoutCancel(reqCtx)` and runs `app.Handler()(fctx)` on a `fasthttp.RequestCtx` with no `fasthttp.Server` (`fctx.Done() == nil`). Inside `toOpenStorStreamHandler`, `fiberRequest` snapshots `fctx.Done()` (`nil`). When a client disconnects or the server shuts down while `TraceHandler`, `ConsoleLogHandler`, `HealthInfoHandler`, or `BandwidthMonitorHandler` is idle, `adaptor.go:1443` blocks on `bodyStream.Read(buf)` (`io.PipeReader.Read`) and never cancels the handler goroutine until the next keepalive/write or shutdown timeout.
  2. **Direction B (Fiber `xhttp.Server` -> `adaptor.HTTPHandler(console)`):**
     - *5 GiB upload OOM & pre-auth buffering:* `serveRouted` calls `bufferBodyStream(c)` up to `MaxRequestBodySize` (20.5 PiB) *before* `console.Server.ServeHTTP` runs auth, CSRF, or `MaxUploadSize` checks.
     - *Broken console streaming & abort semantics:* `console.Server` relies on `http.ResponseController.EnableFullDuplex()` (to send early rejection responses on unread upload bodies without draining), per-request `r.Context()` disconnect cancellation, and `SetReadDeadline` for upload idle timeouts. `requesthold`'s `watchedWriter` has no `EnableFullDuplex()` and no `Unwrap()`, `fasthttpadaptor` explicitly documents that `SetReadDeadline` cannot control upload read timeouts, and `requesthold.Context.Done()` only closes on server shutdown—never on client disconnect.
     - *S3 middleware interference:* `consoleApp` installs `s3.InstallMiddleware` (`corsMiddlewareFiber` with `*` + `AllowCredentials: true`, `setRequestValidityHandlerFiber` rejecting `.` / `..` in query values such as object keys/prefixes in `/api/download?key=...`, `addSecurityHeadersFiber`, `setCrossDomainPolicyFiber`).
- **Evidence:** `fiber/v3@v3.8.0/middleware/adaptor/adaptor.go:118,530,577,1207,1245-1290,1353-1365,1443-1470`; `fiber/v3@v3.8.0/internal/requesthold/requesthold.go:189-238`; `requesthold/context.go:55-68`; `fasthttp@v1.84.0/fasthttpadaptor/adaptor.go:36,61`; `openstor/internal/s3api/fiber_app.go:120-131`; `configuration-transport.go:63-88`; `fiber_ctx.go:69-90,199-256`; `openstor/internal/adminapi/admin-handlers.go:960-1305`; `openstor-cli/internal/console/response.go:34`; `server.go:258,935`.
- **Smallest plan fix:** Eliminate the spike and Fiber adaptation completely. Serve `console.Server` directly from a dedicated `net/http.Server` listener inside the `openstor` process (e.g., `--console-ui-address`, reusing `--console-certs-dir` / `--certs-dir`), leaving `consoleApp` on `xhttp.Server` (Fiber) completely untouched. (If a single management port is non-negotiable, the only safe way is migrating `consoleApp` itself off Fiber onto native `net/http` with `http.MaxBytesReader` per route—never `adaptor.FiberApp` or `adaptor.HTTPHandler`—which still leaves BLOCKER-2.)

---

### [BLOCKER-2] R3: Shared Origin Between Admin/Health and Console Leaks Live Session Cookies via `TraceFiber` and Weakens Browser Isolation

- **Concrete scenario (Session Hijacking / Privilege Escalation):**
  1. User A (privileged IAM/OIDC admin) signs into the embedded console at `https://console.example.com:9001/`. `console.Server` sets `__Host-openstor_console_session` with `Path=/`, `HttpOnly`, `Secure`, **`SameSite=Lax`**.
  2. User B has **only `admin:ServerTrace`** permission (read-only diagnostics, zero S3/IAM write access) and runs `openstor-cli admin trace`.
  3. User A clicks any link (even from an external site, because `SameSite=Lax` attaches cookies on top-level `GET` navigations) or navigates to `https://console.example.com:9001/openstor/health/live` (or any `/openstor/admin/v3/*` URL).
  4. `consoleApp` routes `/openstor/health/live` through `httpTraceAllFiber` -> `TraceFiber`, which copies **every request header verbatim—including `Cookie`—with zero redaction** into `trace.Info.ReqInfo.Headers` and streams it over `TraceBus` to User B.
  5. User B extracts User A's live `__Host-openstor_console_session` token, calls `/api/session` to retrieve User A's CSRF token, and performs full bucket/object/IAM mutations as User A.
  6. Independently, `consoleApp` installs `corsMiddlewareFiber` with default `cors_allow_origin = "*"` and `AllowCredentials: true` (`Access-Control-Allow-Origin` dynamically reflects any attacker origin), sets weak `Content-Security-Policy: block-all-mixed-content` (no `frame-ancestors 'none'`, no `X-Frame-Options: DENY`, no `X-Content-Type-Options: nosniff`), and serves `/crossdomain.xml` on the console's origin.
- **Evidence:** `openstor-cli/internal/console/native_login.go:22-28`; `openstor/internal/s3api/http-tracer.go:180-191,219-296`; `openstor/internal/adminapi/fiber_health_router.go:27-44`; `fiber_admin_router.go:34-260`; `openstor/internal/config/api/api.go:74-76`; `openstor/internal/s3api/fiber_app.go:58-92`; `fiber_middleware.go:154-159`.
- **Smallest plan fix:** Give the console its own origin via a dedicated listener port (`--console-ui-address`). Separately (defense in depth even without shared origin), redact `Cookie` and `Set-Cookie` headers in `s3api/http-tracer.go` (`Trace` and `TraceFiber`) and remove `corsMiddlewareFiber` / `/crossdomain.xml` from management-only listeners.

---

### [BLOCKER-3] R2: Loopback TLS Transport Breaks Multi-Homed, IPv6, DNS-SAN, Cert-Reload, Proxy, and OIDC Deployments

- **Concrete scenarios:**
  1. **No external S3 hostname / DNS-SAN mismatch:** §6.2 states "S3 URL and Admin URL are the server's own external endpoint URLs... keeping the original `Host` and, for HTTPS, the original TLS `ServerName`." The server has **no external S3 URL flag**; `rt.openStorEndpoint` is derived as `https://<localIP4[0]>:9000` (e.g., `https://192.168.1.10:9000`) and `rt.consoleEndpoint` as `https://<localIP4[0]>:9001`. When the server certificate has only a DNS SAN (`s3.example.com`, no IP SAN for `192.168.1.10`), TLS verification fails (`certificate is valid for s3.example.com, not 192.168.1.10`).
  2. **Hardcoded `127.0.0.1:<port>` dial gets `ECONNREFUSED`:** When `--address [::1]:9000` (IPv6 loopback) or `--address 10.0.0.5:9000` (specific interface IP, e.g., Kubernetes pod IP) is configured, nothing listens on `127.0.0.1:9000`.
  3. **Certificate hot-reload & multi-SNI certs break static root pool:** `certs.Manager` watches disk/symlinks and hot-reloads rotated TLS certificates (`pkg/certs/certs.go:182-244`), and `getTLSConfig` loads additional SNI certificates from subdirectories that are not stored in `rt.publicCerts` (`common-main.go:175-204`). Also note `loadConsoleTLSConfig()` currently runs *before* `rt.rootCAs` is initialized (`server-main.go:355-359`, `common-main.go:240`), so `consolePublicCerts` are not even in `rt.rootCAs`. A static startup root pool cloned by `clienttransport.New` fails immediately after a self-signed cert rotation.
  4. **Mixed HTTP-S3 / HTTPS-Console topology unhandled:** `common-main.go:209-245` allows `--console-certs-dir` without `--certs-dir` (`rt.isTLS == false`, `rt.consoleIsTLS == true`). `native`/`oidc` profiles require HTTPS for both S3 and Admin (`cmd/openstor-console/native.go:55-64`), so startup behavior is undefined here.
  5. **`HTTP_PROXY` hijacks loopback & OIDC STS forgotten:** `clienttransport.New` sets `Proxy: http.ProxyFromEnvironment`, routing internal loopback calls to corporate outbound proxies. `storageclient.Config` has no `Transport`/`DialContext` injection point. And OIDC's `AssumeRoleWithWebIdentity` STS call (`cmd/openstor-console/oidc.go:164`) also dials the S3 endpoint and needs the same loopback transport, not only `storageclient`.
- **Evidence:** `openstor/internal/server/server-main.go:147-155,296-308,351-364`; `common-main.go:175-245`; `openstor/pkg/certs/certs.go:182-244`; `openstor-cli/internal/storageclient/client.go:25-29,80-86`; `openstor-cli/internal/clienttransport/transport.go:82-96`; `openstor-cli/cmd/openstor-console/native.go:55-64`; `oidc.go:159-165`.
- **Smallest plan fix:**
  - Derive the actual dial target from the bound listener's `net.Addr` (`127.0.0.1:<port>` for `0.0.0.0`/`""`, `[::1]:<port>` for `::`, or the exact bound IP for explicit interface binds).
  - Set `Proxy: nil` on internal transports and wire the same S3 loopback transport into OIDC's `sts` transport.
  - For TLS verification against the local server's own listener, verify the peer leaf certificate directly against the live `certs.Manager` (dynamic `VerifyPeerCertificate` callback checking active leaf/chain from `rt.tlsCerts` / `rt.consoleTLSCerts`, plus `rt.rootCAs`) rather than snapshotting startup certs—and require explicit `--console-s3-url` (or extract the first DNS SAN / `--console-share-url` host) when SNI/Host matters for SigV4/virtual-host-style buckets. Reject mixed HTTP-S3 + HTTPS-console for `native`/`oidc` at startup.

---

### [BLOCKER-4] Embedded Lifecycle, Shutdown Ordering, and `local`-Mode `Done()` Wedging

- **Concrete scenarios:**
  1. **Orphaned multipart uploads on every shutdown:** `App.Shutdown` calls `rt.cancel()` first (`server-main.go:699`) and then `shutdownAllHTTPServers()`, which shuts down the S3 listener (`httpServer`) *before* `consoleHTTPServer` (`helpers.go:74-88`). During `console.Wait(ctx)`, active multipart uploads attempt `AbortMultipartUpload` against S3 (`storageclient/mutations.go:258-262`, 5s grace). Because S3 is already closed, every abort fails and leaves orphaned multipart parts on disk.
  2. **`local`-mode `console.Server.Close()` permanently bricks the console (or kills the server):** In `local` mode (`s.nativeLogin == nil`), an `outcome_unknown` IAM mutation (`console/iam.go:199`) or self-secret rotation (`console/settings.go:232`) calls `defer s.Close()`, permanently setting `s.closed = true` and closing `s.Done()`. In standalone mode, `cmd/openstor-console/main.go:196` exits the console process on `<-handler.Done()`. Embedded in the server, ignoring `Done()` leaves the console permanently returning `503 console_closed` until the entire storage server is restarted, while honoring `Done()` by shutting down the listener kills the Admin API (or the entire storage server).
  3. **Startup readiness race:** `server-main.go:264,287,311` launches `go rt.iam.Init(...)`, `go httpServer.Start()`, and `go consoleServer.Start()` concurrently; `xhttp.Server` binds sockets inside `Start()` with no readiness barrier. `console` can accept login requests before S3/Admin listeners are bound or before `rt.iam.Initialized()` is true (returning spurious `503 ServerNotInitialized` from `/openstor/admin/v3/self-credentials`).
- **Evidence:** `openstor/internal/server/server-main.go:264,284-315,697-722`; `helpers.go:74-88`; `openstor/internal/xhttp/server.go:63-112`; `openstor/internal/adminapi/admin-self-credentials.go:61`; `openstor-cli/internal/console/iam.go:199-215`; `settings.go:19,232-243`; `openstor-cli/internal/storageclient/mutations.go:258-262`; `openstor-cli/cmd/openstor-console/main.go:196`.
- **Smallest plan fix:**
  - Bind TCP listeners synchronously before returning from `Start`/starting the console listener, and gate console logins on both listener readiness and `rt.iam.Initialized()`.
  - Enforce shutdown order: `console.Close()` -> `consoleUIServer.Shutdown(5s)` -> `console.Wait(5s)` (while S3 and Admin listeners remain up!) -> `consoleHTTPServer.Shutdown()` -> `httpServer.Shutdown()` -> `rt.cancel()`.
  - In embedded `local` mode (root credential), disable `s.Close()`-on-IAM-outcome-unknown (root credentials cannot be rotated via IAM API anyway, and `storageclient/iam.go:295` already blocks root self-mutation), or disallow `local` IAM writes entirely and require `native` mode for IAM mutations.

---

### [BLOCKER-5] R4 & CLI Breakage: Phase A SDK Move Explodes Scope and §7 D1 Breaks `openstor-cli`

- **Concrete scenarios:**
  1. Moving `pkg/madmin` + its `go list` closure into `openstor-sdk/v8` moves **~27,200 LOC across 13 packages (106 non-test files)** and injects `gopsutil/v3`, `dswarbrick/smart` (Linux ioctl/SCSI/NVMe + `unsafe`), `ncw/directio`, `secure-io/sio-go`, `montanaflynn/stats`, `golang-jwt/jwt/v5`, and `json-iterator/go` into a lightweight S3 client SDK (see §3 below for exact breakdown).
  2. Deleting `internal/clienttransport` from `openstor-cli` (§7 D1) immediately breaks `openstor-cli/cmd` compilation (`admin-endpoint.go:9`, `lifecycle-target-protocol.go:13`).
  3. Removing `pkg/{madmin,auth,iam/policy,trace}` from `openstor/openstor` fails `buildscripts/check_package_boundaries.py` (`public-package-contract.json` enforces `requireExactDirectPublicPackages: true`).
- **Evidence:** `openstor/pkg/madmin/health.go:28-36`; `encrypt.go:29-31`; `openstor-cli/cmd/admin-endpoint.go:9`; `lifecycle-target-protocol.go:13`; `openstor/buildscripts/public-package-contract.json:5-17,51-53`; `check_package_boundaries.py:390-397`.
- **Smallest plan fix:** Keep `internal/clienttransport` in `openstor-cli`. Drop the separate `openstor/console` repo and Phase A SDK move entirely: move the console packages into `openstor/openstor/internal/console/...` with explicit `architecture-ledger.json` DAG rules restricting their imports to `openstor-sdk/v8`, `pkg/madmin`, and `pkg/iam/policy` (see §3 for the secondary alternative if `openstor-cli` must also drop its `openstor/openstor` dependency).

---

### [BLOCKER-6] R7: Release Pipeline Deadlock Between `openstor/openstor` and `openstor/openstor-cli`

- **Concrete scenarios:**
  1. `openstor/openstor`'s own `.github/workflows/publish-release.yml` and `buildscripts/release-stage.py` currently **require** a passing `openstor/openstor-cli` `console-release-acceptance.yml` run whose `acceptance.json` attests `packagedPrograms == {'oc', 'console', 'server'}` (with `console` extracted from the `openstor-cli` release archive) and matches a byte-identical `buildscripts/console_pair_evidence.py`. §7 D1 deletes `openstor-console` and `console_pair_evidence.py` from `openstor-cli` without updating `openstor/openstor`'s `publish-release.yml` and `release-stage.py`, making it **impossible to publish either repo**.
  2. §7 D2 asks offline `buildscripts/release-preflight.py` to validate remote CI status and clean tree of a second repository (`openstor/console`), which it cannot do during single-repo `--existing` tag CI runs.
- **Evidence:** `openstor/buildscripts/release-stage.py:21,197,219,237-246,279-300`; `openstor/.github/workflows/publish-release.yml:11-49`; `openstor/buildscripts/release-preflight.py:1-5`; `.agents/skills/openstor-release/SKILL.md:113-145`.
- **Smallest plan fix:** Explicitly include updating `openstor/openstor`'s `publish-release.yml`, `release-stage.py`, and migrating `console-release-acceptance.yml` (targeting the server binary/image directly, without `openstor-cli` console archives) in Phase D before deleting CLI console acceptance. Embedding console inside `openstor/openstor` removes the cross-repo preflight problem completely.

---

### [HIGH-1] `--console-ui=on` Default Breaks Existing Deployments, `docker-compose.secure.yml`, and Container Limits

- **Concrete scenarios:**
  1. `openstor/docker-compose.secure.yml:5` runs `command: [server, --console-address, ':9001', /data]` over non-loopback HTTP with no TLS certs and no `--console-auth`. With `--console-ui` defaulting to `on` (§6.3) and `local` forbidden on non-loopback HTTP, **existing HTTP management deployments fail to start on upgrade**.
  2. `dockerscripts/docker-entrypoint.sh:88-93` hardcodes the recognized server flags in `credential_check_required()`. Passing new `--console-*` flags before `server` (or with `--help`) hits the wildcard `-*) exit 0` branch and triggers credential validation unexpectedly.
  3. `docker-compose.secure.yml:17-19` mounts `/` read-only and `/tmp` as a **64 MiB tmpfs** with `HOME: /tmp`. Defaulting `--console-data-dir` to `<config-dir>/console` (`/tmp/.openstor/console`) loses preferences on restart, and defaulting `--console-archive-dir` to `/tmp` with a 5 GiB `--console-max-archive-size` causes ZIP tasks to exhaust `/tmp` (64 MiB) and break other `/tmp` users.
- **Evidence:** `openstor/docker-compose.secure.yml:5,7,17-19`; `openstor/dockerscripts/docker-entrypoint.sh:88-93`; `openstor-cli/internal/console/archives.go:401`; `preferences.go:48-63`.
- **Smallest plan fix:** Default `--console-ui` to `off` (explicit opt-in via `--console-ui-address` or `--console-ui=on`), update `docker-entrypoint.sh`'s flag parser for all new flags, and require an explicit `--console-archive-dir` (or check available filesystem space / warn when archive dir is tmpfs smaller than `max-archive-size`).

---

### [HIGH-2] R6: Root-Credential `local` Profile Inside Server Process Expands Blast Radius & Container Bypass Risk

- **Concrete scenarios:**
  1. Unlike standalone `openstor-console` (which can use a least-privilege CLI alias), embedded `local` mode hardcodes the server's **root credential** (`rt.activeCred`), granting unconditional `IsOwner: true` bypass of all IAM policies on every API call.
  2. The plan drops `--container-listen` (§6.2), meaning in Docker/Compose users bind `:9001` (not `127.0.0.1:9001`) even when Docker publishes `127.0.0.1:9001:9001`—so `local` mode cannot run in containers at all, pushing local Docker users toward either bypassing validation or weakening the loopback check.
  3. Printing the root-backed `Login code:` to stdout (`server-main.go` -> `rt.logStartupMessage`) sends the bearer secret into `rt.consoleSys` (`HTTPConsoleLoggerSys`!), which **broadcasts startup messages to any `openstor-cli admin console` (`ConsoleLogHandler`) subscriber** (`common-main.go:153-158`)! A user with read-only `admin:ConsoleLog` permission could read the root login code from the log stream.
- **Evidence:** `openstor/internal/server/common-main.go:153-158`; `openstor/internal/adminapi/admin-handlers.go:1015-1065`; `openstor-cli/internal/console/server.go:191-194`.
- **Smallest plan fix:** Write any `local`-mode login code directly to `os.Stderr` (never through `rt.logStartupMessage` / `rt.consoleSys` / structured log sinks), refuse `local` mode if `--console-allow-writes` is combined with default root credentials (`auth.DefaultCredentials`), and keep `local` strictly loopback-only with `native` IAM recommended for all non-trivial or container setups.

---

### [MEDIUM-1] R5: Distributed Mode Silently Breaks Multi-Node Expectations & `SelfCredentials` Rotation

- **Concrete scenario:** In distributed erasure mode (`rt.isDistErasure == true`), `iam.Sys.SelfCredentialsRotationSupported()` is disabled on multi-node/external setups (or propagates via peer reloads); preferences on `<config-dir>/console`, active uploads, ZIP archives, and sessions are node-local. If an operator puts `--console-address` behind a round-robin load balancer (the standard OpenStor distributed setup), every subsequent browser request lands on another node and fails with `401 login_required`, while OIDC login callbacks fail state/binding cookie verification (`400 invalid_callback`).
- **Evidence:** `openstor/internal/adminapi/admin-self-credentials.go:50-55`; `openstor-cli/internal/console/oidc_login.go:130-150`; `preferences.go:57-63`.
- **Smallest plan fix:** Because `--console-ui` should be opt-in, in distributed mode require `--console-ui-address` to be enabled only on a designated node or with explicit `--console-node-local-ack` / documented sticky-session reverse-proxy configuration, and reject non-sticky multi-node expectations clearly in startup logs and docs.

---

### [MEDIUM-2] S3 Protocol Compatibility: Reserved Paths, `/.openstor.sys`, and Virtual-Host `OPENSTOR_DOMAIN`

- **Concrete scenario:** Plan §6.1's routing table lists `/openstor/<anything-else>` as reserved-bucket rejection, omitting `/.openstor.sys/...` (`types.IsOpenStorMetaBucket`). More importantly, if `OPENSTOR_DOMAIN` is set on the server, `storageclient.New` uses `Path: "auto"` (`client.go:67`), which may construct virtual-host-style requests (`<bucket>.<s3Host>`). If the loopback transport overrides dialing to `127.0.0.1:<port>` while preserving `Host: <bucket>.<s3Host>`, virtual-host requests with a `<bucket>.` prefix will fail TLS `ServerName` matching unless the server certificate has a wildcard SAN `*.<s3Host>`—even when the base certificate is valid for `<s3Host>`.
- **Evidence:** `openstor/internal/s3api/fiber_middleware.go:145`; `openstor-cli/internal/storageclient/client.go:67-76`.
- **Smallest plan fix:** Force `Path: "on"` (`BucketLookupPath`) for the server-internal embedded `storageclient` (the console's internal loopback hop never needs DNS-style bucket subdomains; `ShareURL` remains independent for external presigned links).

---

## 3. Phase A Scope Assessment & Smallest Viable Alternative

### Is Phase A realistically scoped? **No.**

The plan frames Phase A1 as moving "only the parts required by the wire types" of `pkg/madmin`, `pkg/auth`, `pkg/iam/policy`, and `pkg/trace` into `openstor-sdk/v8`. Measuring the actual `go list` closure reveals **13 server packages, 106 non-test Go files, ~27,200 LOC**, and deep server/OS coupling:

| Package / Types | LOC | Why it explodes |
| --- | ---: | --- |
| `pkg/madmin` (`health.go`, `encrypt.go`, `user-commands.go`, `remote-target-commands.go`) | 5,000 | `health.go:28-36` embeds `gopsutil/v3/{cpu,disk,host,mem,process}`, `pkg/disk.{Latency,Throughput}`, `pkg/net.{Latency,Throughput}`, and `pkg/smart.Info` directly in exported wire structs. `encrypt.go:29-31` pulls `pkg/argon2` + `secure-io/sio-go`. |
| `pkg/iam/policy` + `pkg/bucket/policy` + `pkg/bucket/policy/condition` | 16,402 | `madmin.AccountInfo.Policy`, `AddServiceAccountReq.Policy`, and `UpdateServiceAccountReq.NewPolicy` embed `iampolicy.Policy`. `pkg/iam/policy` bundles the full server-side policy **evaluation engine** (`IsAllowed`, `Args`, `GetPoliciesFromClaims`) and all 19 condition-function files (`pkg/bucket/policy/condition`). Moving `pkg/bucket/policy` also collides with the **already existing `openstor-sdk/v8/pkg/policy`**. |
| `pkg/disk` (23 OS-specific files) | 1,310 | Pulled solely for `disk.Latency` & `disk.Throughput` (`health.go:26-44`), but the package contains `directio`, `fdatasync`, `statfs` across 10 OSes, and `GetHealthInfo` (writes 256 MiB O_DIRECT benchmark files) + `github.com/ncw/directio` + `github.com/montanaflynn/stats`. |
| `pkg/smart` | 728 | Pulled solely for `smart.Info` (`types.go:175`), but pulls `github.com/dswarbrick/smart/{drivedb,ioctl,scsi,utils}`, gzipped drive DB (`bindata.go`), Linux NVMe `ioctl`s, and `unsafe`. |
| `pkg/net` | 1,064 | Pulled solely for `net.Latency` & `net.Throughput` (`health.go:23-41`), but contains server `Host`/`URL` parsers imported by 15+ `openstor/internal/*` packages + `montanaflynn/stats`. |
| `pkg/auth` + `internal/jwt` | 1,105 | `madmin` uses `auth.Credentials` + length validators, but `pkg/auth/credentials.go:28-29,248-274` couples `Credentials` to `internal/jwt`, `golang-jwt/jwt/v5`, and `json-iterator/go`. |
| `pkg/argon2`, `pkg/wildcard`, `pkg/trace`, `pkg/bandwidth` | 1,635 | Transitive closure (argon2 crypto, wildcard matching, trace/bandwidth wire structs). |

**Total blast radius:** ~27.2k LOC moved across 3 repos, 259 server files rewriting imports, 10+ heavy third-party deps added to `openstor-sdk/v8`, `public-package-contract.json` + `architecture-ledger.json` broken.

### Smallest Viable Alternatives

1. **Recommended (Primary): Embed the console subtree directly inside `openstor/openstor/internal/`—skip Phase A and the `openstor/console` repo entirely.**
   - `openstor/console` has **only one consumer** (`openstor/openstor`) and publishes no binaries or images (§5). Creating a separate Git repo for a single-consumer library is the sole driver of both Phase A's 27k-LOC move and R7's cross-repo release coupling.
   - Move `internal/{console,consoleapi,storageclient,oidc}` (plus a minimal local transport helper, leaving `internal/clienttransport` in `openstor-cli`) into `openstor/openstor/internal/console/...`.
   - Enforce the exact isolation rule ("console only imports `openstor-sdk/v8`, `pkg/madmin`, `pkg/iam/policy`, never `internal/storage|iam|s3api|adminapi|server`") in `openstor/buildscripts/architecture-ledger.json` and `check_package_boundaries.py`, which already run in CI.
   - **Cost:** Zero SDK changes, zero `gopsutil`/`smart`/`directio` pollution in `openstor-sdk/v8`, zero cross-repo pseudo-version churn.

2. **Secondary (only if decoupling `openstor-cli` from `openstor/openstor` is an independent requirement):**
   - Do **not** dump the current closure into `openstor-sdk/v8`. Create a thin, decoupled **`pkg/madmin` wire split** (either in a separate `openstor/madmin` module or `openstor-sdk/v8/pkg/madmin`):
     1. Define pure-data `Latency`, `Throughput`, `SmartInfo`, and `Sys*` JSON DTOs inside `madmin/health.go` (severs `pkg/disk`, `pkg/net`, `pkg/smart`, `directio`, `dswarbrick/smart`, `montanaflynn/stats`, and optionally `gopsutil`—keeping hardware collectors in `openstor/internal/`).
     2. Split `pkg/auth` into wire-only `Credentials` + `IsAccessKeyValid`/`IsSecretKeyValid` (severs `internal/jwt`, `golang-jwt/jwt/v5`, `json-iterator/go`).
     3. Replace `*iampolicy.Policy` in `madmin` request/response structs with `json.RawMessage` (or a tiny wire-only JSON schema validator without `IsAllowed`/conditions), leaving the 16.4k-LOC evaluation engine (`pkg/iam/policy`, `pkg/bucket/policy`, `pkg/bucket/policy/condition`) in `openstor/openstor`.

---

## 4. Answers to the Five Open Questions (§10)

1. **Root-of-management-listener mounting vs fixed sub-path (`/console/`)?**
   - **Neither on the shared management listener—mount at root (`/`) of a dedicated console listener (`--console-ui-address`).** Sharing the management origin with `/openstor/admin/*` and `/openstor/health/*` creates a concrete cookie-exfiltration path via `TraceFiber` (BLOCKER-2) and forces broken Fiber/net-http adaptation (BLOCKER-1). On its own listener/origin, mounting at `/` avoids rewriting `console.New`, `web/app.js` (~40 hardcoded `/api/...` routes), `index.html`, and `__Host-` cookie `Path=/` invariants, while eliminating both blockers cleanly.

2. **Loopback transport vs pure in-process `RoundTripper`?**
   - **Keep loopback TCP transport, fixed for BLOCKER-3.** An in-process `RoundTripper` against Fiber (`s3App`/`consoleApp`) requires calling `fasthttp` directly with synthetic `net.Conn`/pipes (`net.Pipe()`), reintroducing `adaptor`-class deadlocks, buffering, and missing `r.TLS` / `RemoteAddr` / `HeaderReceived` semantics. A real loopback TCP `http.Transport` (with `Proxy: nil`, `BucketLookupPath`, dial target derived from the actual bound listener `net.Addr`, dynamic peer-cert verification against `certs.Manager`, and shared with OIDC's STS client) exercises the exact real S3/Admin listeners, SigV4 `Host` signing, and streaming backpressure with minimal code.

3. **Does sharing one origin between Admin API and console introduce a concrete privilege-escalation path?**
   - **Yes—confirmed (BLOCKER-2).** Even though Admin API routes require SigV4 (so browser cookies cannot directly authenticate to `/openstor/admin/v3/*`), the `__Host-openstor_console_session` cookie uses `Path=/` and `SameSite=Lax` in native/OIDC modes. Any top-level `GET` navigation to `/openstor/health/live` or `/openstor/admin/v3/*` on the shared origin sends that cookie to `consoleApp`, where `TraceFiber` (`http-tracer.go:180-296`) broadcasts the unredacted `Cookie` header to any user holding `admin:ServerTrace`, escalating read-only trace access into full impersonation of the victim's console session. Additionally, `consoleApp` enables `cors_allow_origin="*"` with `AllowCredentials: true` and weak CSP on that origin. Separate origins eliminate this class of bug structurally.

4. **Is `local` profile using the root credential acceptable for loopback-only development, or require native/OIDC always?**
   - **Acceptable only as an explicit, loopback-only development opt-in with strict guardrails; never default, and prefer `native` IAM for anything beyond local single-node dev.** Specifically: (a) refuse `local` mode on non-loopback addresses or when combined with default root credentials + `--console-allow-writes`; (b) write the one-time login code directly to `stderr`, never to `rt.logStartupMessage` / `rt.consoleSys` (HIGH-2); (c) disable `local` IAM mutations (or handle `s.Close()` without bricking/killing the server, BLOCKER-4); and (d) require `native` or `oidc` over HTTPS for all non-loopback and container deployments.

5. **Should `--console-ui` default to `on` when `--console-address` is present, or require explicit opt-in?**
   - **Require explicit opt-in** (best expressed as a dedicated `--console-ui-address` flag rather than overloading `--console-address`). Defaulting `--console-ui` to `on` whenever `--console-address` is set silently breaks existing Admin-only HTTP deployments—including `openstor/docker-compose.secure.yml` (`--console-address :9001`, HIGH-1)—unexpectedly exposes a browser attack surface on headless clusters, and conflates Admin API lifecycle/CORS/TLS with browser UI requirements. Explicit opt-in keeps upgrades 100% backward compatible and fail-closed.
