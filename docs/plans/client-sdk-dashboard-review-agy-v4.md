# Final Simplicity Review: `client-sdk-dashboard-v4.md`

**Reviewed plan:** `client-sdk-dashboard-v4.md` (amending `client-sdk-dashboard-v2.md` and `client-sdk-dashboard-v3.md`)
**Verdict:** **APPROVE**

No concrete new blockers were found across `openstor`, `openstor-cli`, or `openstor-sdk`.

## Source Verification by Review Axis

1. **Local-mode removal — code paths and test viability**
   - Every browser API route in `openstor-cli/internal/console/` dispatches through `sess.runtime.{backend,writer,settings,preferences}`, populated per session by `nativeLogin` (`session_clients.go:96-148`, `server.go:714-729`) or `oidc` (`oidc_login.go:47-81,205-221`). Deleting local login code, CLI `config.json` loading (`cmd/openstor-console/config.go`), and `OPENSTOR_CLI_*` env handling leaves zero orphaned runtime paths—and drops dashboard's only import of `openstor/pkg/certs`.
   - All 13 local-mode unit test files in `internal/console/*_test.go` have a direct replacement in the existing native test harness (`native_login_test.go`: `nativeFixture`, `nativeSignIn`, `nativeRequest` with `r.TLS = &tls.ConnectionState{}`, plus `httptest.NewTLSServer` for real-socket stream/download tests).
   - Real-server acceptance (`test-console-integration.py`, `console_write_acceptance.py`, `console_settings_acceptance.py`, `console_features_acceptance.py`, `test-console-range-real.py`) can move cleanly to `single-tls`/`dual-tls` with native IAM users (`test-console-range.py:42` already supports native credentials and `--ca`; `test-console-diagnostics.py` tests `storageclient` directly). Root login denial is already verified in `console_native_acceptance.py:113`, and STS self-account/rotation denial belongs to OIDC (`settings.go:195`).
   - Implementation note: `test-real-protocol-ci.py` and the triple-gate evidence validator replacing `console_pair_evidence.py` must align required profiles from `single-http,dual-http,dual-tls` to `single-tls,dual-tls`.

2. **Native coverage of storage, settings, and IAM flows**
   - Native mode covers all storage operations (list, download, range/conditional GET/HEAD, uploads, deletions, rename, bucket create/delete, versions, HTTPS `--share-url` presign, ZIP archives, server diagnostics), all bucket CAS settings (`policy`/`versioning`/`lifecycle`), own-secret rotation (`native_rotation.go`), and per-principal preferences.
   - All 19 `consoleapi.ValidIAMAction` operations and all 5 IAM read routes are enabled in `nativeIAMActionAllowed` (`internal/console/iam.go:226-227`) and UI (`internal/console/web/app.js:2336-2340`). The only differences from local mode are deliberate security invariants: native rejects root login (`storageclient/native_auth.go:19`) and requires `group.create` to start empty (`iam.go:47`, matching UI `"Create empty group"`, before relationship-proof `group.add-members`).

3. **Safety of deleting local-only `Backend`/`BackendFactory`/preferences branches**
   - `Config.{Backend,BackendFactory,LoginCode,Identity}`, `Server.{backend,backendFactory,writer,settings,preferences,rotating,code}`, `Server.Done()` process self-exit (`main.go:202`), and non-`__Host-` cookies are strictly isolated to `!native` (`server.go:170` rejects them in native/OIDC; `settings.go:138` keeps `s.rotating == false` in native).
   - Shared per-session ownership (`backendLifetime`, `s.clients`, `s.workers`, `s.userPreferences`/`principalPreferences` ref-counting, `s.nativeRotating`/`s.nativeUserChanging`) is used by native and OIDC and stays intact; removing the borrowed-backend path eliminates `lifetime == nil` special cases.

4. **`consoleAdmin` -> `admin` server authorization/bootstrap audit**
   - Go policy value is already `iampolicy.Admin` (`openstor/pkg/iam/policy/constants.go:86`), and `setDefaultCannedPolicies` (`openstor/internal/iam/iam.go:2125-2127`) is the sole runtime registration of `"consoleAdmin"`.
   - No authorization, bootstrap, persistence, STS, or OIDC path matches `"consoleAdmin"` by string; root uses `iampolicy.Admin` directly (`admin-handlers-users.go:1099`, pinned by `admin_account_info_test.go:93`). No name collision exists among default canned policies (`writeonly`, `readonly`, `readwrite`, `diagnostics`, `admin`).
   - Remaining references are confined to 2 server tests (`admin_handlers_users_security_test.go:54`, `admin_account_info_test.go:93`), 3 CLI acceptance scripts, and 4 website doc lines.

5. **Independent dashboard configuration, local dev, secrets, and package simplification**
   - Direct-HTTPS enforcement (`native.go:27-76`, `server.go:170,279`, `__Host-` `Secure` cookies) and file-backed secret handling (`--tls-key`, POSIX `0077`/symlink-checked `--oidc-client-secret-file` in `oidc.go:64-92`, zero static S3 credentials in `native.go:83`) leave no unresolved requirement under `OPENSTOR_DASHBOARD_*` env/flag binding (env vars carry file paths for key/secret files, never inline secrets).
   - Implementation notes already aligned with v4 §1: default `$HOME/.openstor-dashboard` must be wired into `runNative` too (current `native.go:118` leaves `opts.dataDir` empty, making preferences in-memory when `--data-dir` is omitted); `--session-ttl` should apply to both `native` and `oidc` (current `main.go:94` restricts it to OIDC); `storageclient.New` (`client.go:79`) should explicitly reject partial `AccessKey`/`SecretKey` pairs.
   - `openstor-cli/pkg/{httptracer,colorjson}` can legally import `openstor-cli/internal/term` within the same module; `internal/server/web` (or `web`) satisfies Go `//go:embed` locality cleanly.

## Gate Decision

**APPROVE** — `client-sdk-dashboard-v2.md` + `client-sdk-dashboard-v3.md` + `client-sdk-dashboard-v4.md` have no remaining architectural blockers and are ready for implementation.
