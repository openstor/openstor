# OpenStor Console Architecture

**Status:** APPROVED by agy final architecture/lifecycle review; OpenStor naming review corrections applied.
**Decision driver:** optimize the final architecture, not the size of the change.
**Implementation:** implemented; durable remote Console asset publication is a separate authorized release step.

## 1. Final architecture

OpenStor ships one application, one server binary and one server image:

- `:9000` / `--address`: S3, STS, internode RPC, health and metrics.
- `:9001` / `--console-address` (optional): one native `net/http` management listener serving `/openstor/admin/v3/*`, embedded Console static assets under `/openstor/console/`, OIDC browser routes under `/openstor/console/api/oidc/*`, and a public runtime bootstrap document at `/openstor/console/runtime-config.json`.
- The S3 listener never serves Admin or Console. When `--console-address` is absent there is no management listener and no Admin API. The existing single-port Admin fallback is removed rather than retained as a second request path.
- `--console-certs-dir` supplies the optional dedicated management keypair. No `--admin-address`, `--admin-certs-dir`, environment aliases or compatibility routes remain.
- The Console is a pure static frontend. There is no Console Go backend, SDK self-client, generic S3 proxy, in-process `s3api` dispatch or second Console Cookie session.
- `openstor/console` is an independent frontend source/build repository derived from RustFS Console. It has no runtime service, backend binary, service image, deployment controller or independent application release train.
- Browser code talks directly to the real S3/STS and Admin APIs with short-lived STS credentials and SigV4. Admin and Console are same-origin on the management listener; S3/STS may be a separate origin with an exact CORS policy.

The only Console session is a temporary credential set. There is no second session implementation.

## 2. Upstream and repository boundaries

### Frontend source baseline

Use the last stable Admin V3 Console release, not the Admin V5-oriented main branch:

- Repository: `rustfs/console`.
- Tag: `v0.1.52`.
- Commit: `dea797f2e4e38a1295a9612aef96d7b9d3dacda7`.
- Static asset evidence for comparison: `rustfs-console-v0.1.52.zip`, SHA-256 `89715f0f0c94434ce0ed02c0b70832b6c65ba60931bd32260eed2c453319a506`.

Server design references use `rustfs/rustfs` commit `a3cacda577389e5c1679a2e941beb2d08df814f8` as comparative evidence only. OpenStor does not adopt RustFS module code or runtime dependencies.

The `console` repository's active main branch starts from the pinned RustFS Console source history. The old Go Dashboard history is archived; no active Go service remains. Preserve `LICENSE`, any `NOTICE`, `CREDITS`, upstream copyright headers and exact source provenance. UI branding changes to OpenStor without deleting attribution. Release archives contain licenses, NOTICE/CREDITS, SBOM and provenance.

### Server baseline

- `openstor`: `b6aedef`.
- `openstor-sdk`: `6af062c`.
- `openstor-cli`: `d045e59c`.
- `charts`: `905259c`.
- `website`: `e4913e4`.
- `migrator`: `c197e81`.
- `openstor-kits`: unchanged.
- Existing `console` repository: old service replaced by the pure frontend tree, not maintained as an alternate implementation.

## 3. Runtime listener and static assets

The management listener is a small native lifecycle wrapper in the existing startup/shutdown path. It does not adapt Fiber Admin routes or install the S3 Fiber middleware stack.

Routes:

- `/openstor/admin/v3/*`: existing Admin handlers with their existing SigV4/IAM authorization.
- `/openstor/console/api/oidc/*`: only browser OIDC authorization, callback and logout transaction endpoints.
- `/openstor/console/runtime-config.json`: unauthenticated `GET`, `Cache-Control: no-store`, returning only the validated Admin/S3/STS public origins, requested session duration, deployment identity and non-secret capability/version data. It is not a credential or a proxy.
- `/openstor/console/*`: immutable static JS/CSS/images plus SPA fallback for frontend routes.
- `/openstor/health/*`: management health behavior where currently required.
- Everything else: not found. No S3 CORS, `/crossdomain.xml`, storage handlers, internal peer routes or arbitrary Console JSON proxy.

Root/default credential and transport guards are fail closed:

- Default root credentials are allowed only when both listeners bind literal loopback IPs.
- A non-loopback Console requires direct TLS or an explicit trusted-proxy configuration with exact `X-Forwarded-Proto: https` and fixed public host validation.
- `OPENSTOR_CONSOLE_PUBLIC_URL` fixes the browser/OIDC origin.
- `OPENSTOR_CONSOLE_S3_PUBLIC_URL` is the explicit browser-reachable S3/STS origin used by frontend configuration and presigned links.
- No `OPENSTOR_DASHBOARD_*`, `OPENSTOR_CLI_*`, `RUSTFS_*`, CLI alias import or old Console environment configuration.

## 4. Native login and STS

### 4.1 Protocol

The native login page follows the RustFS Console protocol:

1. Browser uses the entered long-term root or IAM key once to sign STS `AssumeRole` against the S3/STS endpoint.
2. Long-term secret exists only in login memory and is never stored or sent by later Console calls.
3. Server returns `AccessKeyId`, `SecretAccessKey`, `SessionToken`, `Expiration`.
4. Browser uses the temporary set for all later S3/Admin SigV4 calls. No Console-specific credential proxy exists.

### 4.2 Root-derived credentials

Implement an explicit root branch end to end:

- Authenticate the configured root credential and keep `owner` information from `checkAssumeRoleAuth` through issuance.
- Skip ordinary `PolicyDBGet` for root; never insert root into `iamUsersMap` or synthesize an IAM policy.
- Generate a server-marked `root` child with `ParentUser == configured root access key`, nonzero expiry, and a current parent epoch.
- Temporary and service-account credentials still cannot mint further temporary credentials.
- Root-derived owner authority is recognized only by an explicit root authorization branch. `GetUser`, `IsAllowed`/`IsAllowedSTS`, Admin authorization and service-account escalation checks all recognize that branch; it never uses the generic `args.IsOwner` early return for a temporary child. It validates the stored credential kind, full session token, root parent, per-child SessionGeneration and current root epoch.
- External/OIDC claims cannot create the root marker. The root parent may remain absent from `iamUsersMap` without failing this typed branch.
- An inline root session policy is always evaluated with explicit Deny and positive-allow semantics and `IsOwner=false`/`DenyOnly=false`. The result is owner-capability **AND** inline-policy allow. The same intersection applies to S3, Admin and service-account sub-policy checks.
- Native IAM temporary credentials retain parent-current-policy evaluation plus optional session-policy restriction.
- Root-derived credentials work for the same Admin/S3 operations that direct root credentials can perform, including service-account management; tests cover every bypassing early return rather than assuming generic IAM behavior is enough.

### 4.3 One lifetime rule

Use the RustFS-compatible rule for every native AssumeRole caller:

- Default `3600` seconds.
- Accepted range `900`–`43200` seconds. Values outside that range are rejected with a typed error; there is no hidden clamp and no generic seven-day exception.
- `OPENSTOR_CONSOLE_SESSION_DURATION` defaults to `3600`, with the same range, and is delivered by the runtime bootstrap document. The frontend must await that document before constructing clients. Missing, malformed or out-of-range session duration fails closed to a 3600-second default, never the upstream 43200-second fallback; missing or invalid public endpoint origins fail closed by rejecting bootstrap rather than substituting the management origin for S3/STS endpoints.
- No generic seven-day exception. The server, not browser headers, enforces the bound for native AssumeRole **and** direct WebIdentity calls; an omitted WebIdentity duration uses 3600 seconds, not the ID token's unbounded remaining lifetime.
- `SetTempUser` rejects non-temporary, sentinel-expiration, missing-expiration or already-expired credentials.
- OIDC callback always supplies a bounded duration and the final expiration is the earlier of configured duration and validated ID-token expiry.
- No silent long-term-key refresh. Expired sessions require a new login.

## 5. OIDC browser login

Implement one native management OIDC flow, not a second session service:

- Auth Code + PKCE S256, random `state`, OIDC `nonce`, exact redirect matching, single-use expiring transaction bound to `OPENSTOR_CONSOLE_PUBLIC_URL`.
- Server-side code exchange, issuer/audience/azp/signature/time/nonce validation before calling the existing STS WebIdentity implementation.
- The same issuer and audience validation applies to `AssumeRoleWithWebIdentity`; a valid signature from a shared JWKS is not sufficient.
- Callback returns the temporary credential set once through a credential-bearing fragment that is immediately consumed and removed with `history.replaceState`. Raw ID/refresh tokens and client secrets never reach browser storage.
- External parent claims are ignored for owner/revocation authority. A typed `ParentKind` distinguishes root, iam and oidc records. For an OIDC record, the server stores a collision-resistant issuer/client/subject namespace, provider ID and ProviderRevision in the existing temporary credential identity and signed claims. A raw subject or `parent=root` cannot create owner authority or collide with a native parent.
- `GetUser`, `IsAllowedSTS`, cap accounting and revocation all understand this OIDC kind instead of treating its virtual parent as a native IAM user. Provider lookup/ProviderRevision validation fails closed when disabled, removed, mismatched or unavailable while authoritative configuration is reachable; stale-peer behavior follows the explicit consistency model in §6.5.
- Interactive logout is signed exact-self revocation (`revoke-tokens/self`) plus local session cleanup only. RP-initiated logout is not implemented (explicit non-goal).

### 5.1 OIDC Back-Channel Logout 1.0 — required in the initial implementation

Implement the complete relying-party back-channel flow, not a future stub:

- `POST /openstor/console/api/oidc/backchannel-logout/{provider}` accepts only `application/x-www-form-urlencoded` with a bounded body containing exactly one `logout_token`. It is public to the IdP, authenticated by the Logout Token rather than a browser Cookie or Admin signature, and has strict rate/body limits.
- Validate the Logout Token as an ID-token-like JWT with the provider's trusted algorithms/JWKS: exact configured `iss`, `aud` containing the OpenStor client ID, valid `iat` and short-lived `exp`, required `jti`, an `events` JSON object containing `http://schemas.openid.net/event/backchannel-logout` whose value is also a JSON object (unrecognized claims/members remain allowed), and no `nonce`. Accept optional `typ=logout+jwt` but do not require it for provider compatibility.
- Require `sub`, `sid`, or both. With `sub`, derive the same issuer/client/subject virtual parent used at issuance. Persist an optional `sid` and an issuance timestamp in the existing OIDC `UserIdentity` record, not in another session store. With both, require a consistent match. Unknown/already-revoked sessions are an idempotent success.
- Select matching records in the existing OIDC `UserIdentity` registry by validated provider plus the `sub`-derived virtual parent and/or `sid`, then apply the `iat` issuance-time predicate. For each selected record, call only the exact access-key + `SessionGeneration` purge and peer-invalidation primitive. Back-Channel Logout **must not invoke parent/provider-wide revocation and must not rotate `ParentEpoch` or `ProviderRevision`**. A delayed logout cannot revoke a newer login, another subject, or a nonmatching `sid`.
- Keep a bounded, expiring local `jti` replay cache with an atomic in-flight reservation committed only after peer invalidation succeeds (released on partial failure so retries run). Cross-node replays remain idempotent because purge is exact-generation matched and peer invalidation is idempotent. This cache is replay metadata, not another credential/session registry. Repeated valid logout requests are idempotent and do not produce duplicate revocation effects.
- Return `200 OK` with `partial: false` only after local purge, peer invalidation and `jti` replay commit all succeed (and with `duplicate: true, partial: false` for idempotent retries of an already-committed `jti`). Return `400 Bad Request` for invalid `logout_token`/request validation failures, `405 Method Not Allowed` (`Allow: POST`) for non-POST methods, `429 Too Many Requests` (`Retry-After: 1`) when the per-IP rate limit is exceeded, and `503 Service Unavailable` with `Retry-After: 1` and `partial: true` (plus `peerErrors` on peer failures) for retryable conditions (same `jti` still in flight, transient local purge failure, or peer invalidation failure) without committing the replay marker and releasing any owned reservation so retries execute idempotently. All responses use `Cache-Control: no-store`. An internal partial failure is never reported as a successful cluster-wide revocation.
- Continue accepting a correctly signed logout for a previously trusted provider even when that provider is disabled, so offboarding can revoke old sessions; never use that path to issue new credentials. Retain every historical validation profile (provider ID, issuer, client ID/audience, allowed algorithms and JWKS) until no `UserIdentity` issued under that revision can remain unexpired, plus the accepted Logout Token expiry/clock-skew window. With the current maximum this is at least **43200 seconds plus the token window** after each disable/revision; recency or capacity eviction must not shorten it. Historical profiles authorize revocation only, never issuance or current `ProviderRevision` authorization.

Back-channel logout complements, rather than replaces, exact-self interactive logout and expiry cleanup. It closes the IdP-initiated logout/disable/offboarding window without relying on an active browser.

## 6. One versioned temporary credential registry with bounded lifecycle

There is one credential registry: existing IAM `STSUser` identity and mapped-policy records plus their caches. No Console session table, cookie store or second credential store is introduced.

### 6.1 One versioned `UserIdentity` record

Use one internal versioned `UserIdentity` consistently in persistence, `iamUsersMap`, IAMStorageAPI, startup/lazy/peer loads and authorization. It carries:

- the existing wire `auth.Credentials`;
- `CredentialKind` and `ParentKind` (`root`, `iam`, `oidc`);
- `ParentEpoch` for native IAM parents;
- a cryptographically random per-issuance **SessionGeneration**;
- provider ID, `ProviderRevision`, optional OIDC `sid`, and issuance timestamp for OIDC parents.

The parent epoch and SessionGeneration live in the existing identity and mapped-policy records, not in a separate session registry. A record that lacks its required kind/epoch/SessionGeneration fails closed rather than being interpreted as a native parent or owner. SessionGeneration is signed into the session token and persisted in both records, so exact delete and compensation can match one generation even when an access key is reused under the same parent epoch.

### 6.2 Parent-scoped serialization and epoch

All native temporary-credential issuance, parent secret/status changes, parent deletion and parent-wide revocation use the same per-parent mutation protocol:

- Use the existing `ObjectLayer.NewNSLock` under the metadata namespace with a hashed parent key. Callers must explicitly acquire/release it with a timeout and propagate the returned context.
- Under that lock, re-read the authoritative parent, revalidate the authenticated secret/current status, count active children and persist the child with the current parent epoch and new SessionGeneration. Recheck before returning success.
- Native parent `ParentEpoch` is part of the versioned identity record and survives startup, lazy load, full reload and peer notifications. Secret rotation, disable, delete/recreate and explicit parent-wide incident revocation rotate it.
- Root has one small epoch metadata record in the existing IAM config namespace, not another session registry. Root rotation or explicit root-wide revocation rotates it.
- OIDC uses `ParentKind=oidc`, its virtual parent and ProviderRevision, never root authority or a caller-supplied parent epoch.

This protocol closes authenticated-but-not-yet-persisted issuance races across peers, including parent re-enable and delete/recreate.

### 6.3 Active-session cap

- Default hard cap: **64 active, unexpired STS credentials per parent** (`OPENSTOR_IAM_MAX_SESSIONS_PER_PARENT`, bounded to a documented safe range), covering root, each native IAM parent and each OIDC virtual parent.
- Count authoritative unexpired temporary credential records while holding the same distributed parent lock used for every issuance. Expired entries are purged before admission.
- At the cap, reject new issuance with a typed retryable limit error. Never evict the oldest or silently revoke unrelated clients.
- The cap applies to generic STS API as well as Console because they share the registry.
- Parent/exact revocation immediately frees capacity. Normal multiple tabs work until the explicit cap; abuse cannot create unlimited records or reload work.

### 6.4 Revocation and generation-checked reconciliation

Two distinct operations:

- **Exact-self revocation:** `POST /openstor/admin/v3/revoke-tokens/self`. The target is derived from the authenticated STS credential and full session token, not a user-supplied access key. A non-admin session may revoke only itself. It cannot revoke a sibling, parent or another user.
- **Parent/provider-wide revocation:** `POST /openstor/admin/v3/revoke-tokens/{provider}` with explicit parent/provider scope. Self parent scope is allowed where appropriate; cross-user scope requires broader Admin authorization. This is used for secret rotation, disable/delete and incident response, not ordinary per-tab logout.

Revocation and reload semantics:

- One idempotent primitive deletes the exact temporary credential identity and mapped policy, compensates partial writes and invalidates both maps. Exact delete/compensation matches access key + SessionGeneration, so a delayed old message cannot remove a successor even under the same parent epoch and identical policy text.
- A dedicated peer invalidation notification carries access key + SessionGeneration and parent epoch where applicable. Every peer purges that temporary generation even if the durable object is already absent. Regular/service-account records are never removed by this path.
- Peer invalidation fan-out is parallel across sessions with a bounded worker pool and per-session timeout budget (never one shared timer consumed serially across all sessions x peers). Peer errors are aggregated with bounded timeout/retry. A cluster-complete revocation is reported only after acknowledgement; otherwise it is reported as partial/failed (`503` with `partial: true`), never success.
- For non-rotating OIDC virtual-parent scopes (where broad non-generational `InvalidateParent` would kill fresh post-revocation logins), exact target `accessKey` + `SessionGeneration` pairs are persisted write-ahead (before any destructive session purge, aborting before deletion if the retention write fails; never silently truncated by count) in a shared IAM configuration record (24-hour expiry) until peer fan-out is acknowledged. Any retry on any cluster node re-reads the durable retained set under the parent lock and re-sends generation-checked `InvalidateTemp` messages; Each acknowledgement removes only the exact target generations delivered by that request via atomic set subtraction under the parent lock, so an older overlapping revocation can never erase a concurrent unacknowledged target; entries are stored with a 24-hour expiry. Because every message is generation-checked, retained targets can never revoke a newly issued session.
- Snapshot/merge is generation checked: an IAMRevision and per-parent epoch/SessionGeneration are captured before and after the authoritative read. Any intervening mutation, invalidation or SessionGeneration change discards and retries the affected snapshot. Every mutation and peer notification carries the new global revision; receivers advance it only monotonically, and a stale snapshot/reload cannot republish an older revision. Missing-entry purge and policy compensation acquire the parent lock and re-read authoritative state before deleting. A time grace may reduce work but never establishes correctness.
- Delete/recreate always generates a fresh parent epoch; identical recreated credentials cannot revive an older generation. Provider configuration changes rotate the ProviderRevision, propagate it through the same revision/notification path, and are checked by OIDC authorization.
- Browser logout snapshots the current credential, performs best-effort signed exact-self revocation, then clears browser state in `finally`. Stale completions compare full session identity and cannot clear a newer login. A failed/offline revocation is reported honestly; expiration remains the final authorization bound.

### 6.5 Explicit distributed consistency model

The design does **not** put a distributed lock on every S3 authorization. That would add a global bottleneck and is unnecessary for this credential model.

- On healthy, synchronized peers, revocation and parent/ProviderRevision changes invalidate the matching session immediately.
- A partitioned peer that cannot obtain fresh authoritative IAM state may continue accepting an already cached, unexpired session until it reconnects and reconciles or the session expires. This is a bounded stale-acceptance window, not a claim of immediate global revocation.
- If a required authoritative lookup is attempted but its lock/read/quorum fails, that authorization fails closed. No new lookup is treated as successful merely because a stale cache exists.
- Partial-revocation responses identify the initiating and peer failures honestly; they never prove denial on a partitioned peer.
- SessionGeneration/parent/ProviderRevision plus generation-checked snapshot/merge prevents stale snapshots from resurrecting a revoked session after reconciliation.

This is the same practical bounded-expiry model used by browser-direct STS architectures. If strict immediate global revocation becomes a requirement later, it needs a separately reviewed authorization-time fencing design.

### 6.6 Expiry, cleanup and failure recovery

- Authentication rejects expired credentials immediately, independent of cleanup.
- Lazy and periodic cleanup delete expired identity and mapped policy from disk and both maps, using one idempotent helper with logged/observable failures and retries.
- On issuance failure after mapped-policy persistence, compensate exactly that new mapping using its SessionGeneration; do not delete a successor's state. On revocation failure, local authorization fails closed while retry finishes disk and peer cleanup.
- Startup never loads expired identities, even if physical deletion failed.
- Physical reclamation is best-effort and observable, not a guaranteed deadline. Authorization expiry is always the hard security boundary.

## 7. Browser storage and CORS

### Storage

- **Native root owner credentials are memory-only** and are cleared on full document load/reload/session restore, so a browser restart cannot recover an owner session. Native IAM and OIDC credentials use **sessionStorage only**, acknowledging that a browser's session-restore feature may recover an unexpired non-root session.
- Persistent localStorage/IndexedDB contains only non-secret endpoint/UI preferences. It never contains root/IAM/OIDC SecretAccessKey or SessionToken.
- Session key is scoped by Console route and API/S3/STS endpoint; long-term root secrets and legacy `auth.permanent` are never accepted.
- Clear on exact logout, current-session `ExpiredToken`/`InvalidAccessKeyId`, timer expiry, malformed record and deployment change.
- Check expiry before requests and on a timer, including when an idle tab regains visibility.
- A stale tab or response compares the full session identity before clearing or revoking, so it cannot invalidate a newer login.

### CORS

S3/STS cross-origin requests are enabled only for the exact serialized `OPENSTOR_CONSOLE_PUBLIC_URL` origin:

- Non-loopback deployments require HTTPS. HTTP is allowed only when both Console and S3/STS public endpoints are validated literal-loopback URLs, including the exact configured loopback port.
- Exact serialized Origin match; no suffix, `null`, arbitrary reflection or wildcard credentialed CORS.
- Allow only required S3/STS methods and the complete SDK/SigV4 header set (`Authorization`, `X-Amz-Date`, `X-Amz-Security-Token`, `X-Amz-Content-Sha256`, plus required content/checksum/metadata/range/copy headers).
- Expose only response headers consumed by the UI, including ETag/version/request/object-lock headers as needed. Set `Vary: Origin` correctly.
- Cookie credentials are not required for Authorization-header SigV4 and are not enabled merely to make the flow work.
- Admin and Console are same-origin on the management listener; the management listener has no S3 CORS mount.

## 8. Frontend scope

Retain and adapt the stable RustFS frontend's supported components:

- Native/root/IAM/OIDC login and bounded session lifecycle.
- Bucket/object browsing, upload/download, multipart, copy/rename/delete, version history.
- IAM users, groups, policies, bindings and service accounts.
- Bucket policy/versioning/lifecycle and standard S3 Object Lock (Retention and Legal Hold). Per-bucket CORS configuration is unimplemented on the server and has no Console editor; OpenStor event hold, replication and ILM remain CLI/Admin/S3-owned rather than Console pages.
- Presigned sharing, ZIP/download and diagnostics supported by the OpenStor APIs.
- i18n, accessibility and browser tests.

Remove, do not merely hide failing buttons:

- RustFS trademarks, logos, product/community links and `/rustfs/*` paths.
- License/enterprise, external KMS/KES/SSE, site replication/federation, vectors/table catalog, RustFS-only pool operations and migration workflows.
- Admin V4/V5 runtime/capability calls and RustFS-only response schemas.
- Old Go backend, Docker service, CLI alias, Cookie/CSRF dispatch backend and triple-application runtime release gates.

OpenStor uses `/openstor/admin/v3/*`. The frontend capability model comes from actual OpenStor Admin/S3 responses, not a RustFS feature flag. Replication and ILM remain in CLI/Admin ownership unless a supported OpenStor UI flow is explicitly accepted later.

## 9. Build and release

- Console CI runs type-check, lint, unit/contract/browser tests and Next static export with `basePath=/openstor/console`.
- It produces `openstor-console-<tag>.zip` with `index.html` and source/version provenance. This is a static build input, not a runtime service release.
- OpenStor build consumes a pinned version/URL/SHA-256 record; no floating latest.
- Fetch validates SHA-256, safe archive members, expected files and `index.html`; failure stops the build.
- Assets are extracted into generated `openstor/internal/console/web/static` and embedded with `//go:embed all:static`.
- Every platform build uses the same asset identity and records Console source commit/tag and SHA-256 in the release manifest/evidence.
- No Dashboard image, independent runtime image, triple-draft dashboard runtime acceptance or old Dashboard deployment remains.
- OpenStor and openstor-cli retain their application release flows; Console static asset identity is additional evidence, not a third runtime application.

## 10. Cross-repository impact

- `openstor`: listener flags, native management server, static assets/OIDC, root STS, parent epoch/cap/revocation/cleanup, Admin self-revoke route, release evidence and tests.
- `console`: pure RustFS-derived frontend, branding, OpenStor Admin V3 contract, supported feature set and static asset release.
- `openstor-cli`: remains an independent command-line client and does **not support or participate in Console implementation**. Changes are limited to mechanical `--console-address` renames and symmetric endpoint-specific CA configuration. S3 supports `--ca`/`CAFile` and Admin supports the existing `--admin-ca`/`AdminCAFile`; each defaults to the CLI global Root CAs, explicitly supplied CA material replaces that default for its endpoint, and the two settings never implicitly inherit from each other. Precedence is flag → alias environment → global environment → alias configuration → global Root CAs. A selected but unreadable/invalid CA fails closed rather than falling through. CA resolution precedes cache lookup, includes CA fingerprints in cache keys, applies to compatible custom HTTPS transports or rejects incompatible ones, and is also passed through alias signature auto-probing before the stable absolute CA path is persisted. No Console pages, browser/OIDC login, frontend assets, Console API, Console-specific commands or Console release flow may be added.
- `openstor-sdk`: unchanged unless a typed Admin revocation client is required for CLI or integration tests; no frontend-specific transport or DTO additions merely for the UI.
- `migrator`: E2E flag rename and server pin refresh when the final server commit exists; metadata behavior otherwise unchanged.
- `charts`: one StatefulSet with opt-in Console management listener, pod-0-pinned Service when multi-pod, no separate Dashboard deployment/image/bootstrap, no old admin flag names.
- `website`: EN/ZH Console architecture, login/STS lifecycle, CORS, listener flags, deployment, release/provenance and unsupported-feature documentation.
- `openstor-kits`: unchanged with evidence.
- Historical backup tree: read-only, not part of the product.

## 11. Acceptance matrix

- **STS/root:** real root and IAM AssumeRole, owner S3/Admin behavior, inline session-policy intersection, duration bounds, no child reissuance, no synthetic root user, service-account management.
- **Lifecycle:** repeated logins to cap, concurrent issuance on multiple peers, exact-self and parent revocation, peer restart/failure/retry, SessionGeneration/generation mismatch, parent rotation/disable/delete/recreate, stale snapshot/merge ordering, partial persistence, expiry and cleanup. Verify the documented bounded stale-acceptance window on a partitioned peer rather than claiming immediate global denial.
- **OIDC:** wrong issuer/audience/nonce/state/PKCE/redirect, callback replay, root/parent collisions, provider disable, exact-self revocation, URL fragment cleanup, and Back-Channel Logout `sub`/`sid`, `jti` replay, delayed-token/newer-login, idempotent repeat and multi-peer propagation cases.
- **Browser:** native/IAM/OIDC login, idle/timer expiry, tab replacement, root memory-only reload/restart behavior, native/OIDC session-restore behavior, no persistent secrets, loopback HTTP and production HTTPS CORS preflight plus attacker origins.
- **S3/Admin:** all retained pages against real OpenStor APIs, including standard Object Lock (retention/legal hold), versioning, multipart, IAM, diagnostics and negative permissions, with negative checks that per-bucket CORS and event-hold editors are absent.
- **Listener:** no Admin/Console on S3, no legacy flags, single native management listener, TLS/trusted-proxy guards and no S3 CORS on management.
- **Build/release:** asset SHA/path/index validation, identical pinned asset across platforms, embedded UI smoke test, license/provenance and no old Dashboard release/deploy references.
- **Topologies:** FS, Erasure, distributed/multi-pool where applicable, plus restart and peer-down cases. Unrun browser, cluster, Docker, kind, GitHub or GHCR scenarios are explicitly reported as not verified.

## 12. Explicit non-goals and removal invariant

- No Console Go backend, S3 reverse proxy, SDK self-client or second storage/IAM implementation.
- No persistent browser-side root secret or owner STS record, generic seven-day Console session or hidden automatic refresh. Server-side versioned UserIdentity persistence remains required by §6.
- No legacy flag/config aliases, dual listener/Admin fallback, old Console session migration or dual UI implementation.
- No independent Console runtime service/image/deployment or floating frontend asset in release builds.
- No RustFS proprietary feature surface, external KMS/LDAP/OPA/site federation or Admin V5 implementation merely to preserve upstream pages.
- No residual old Console/Dashboard implementation, configuration, dependency, route, UI entry, test, deployment or release reference. The active `console` repository contains only the final frontend source/build/test/release files; its old Go service tree is removed, not hidden or maintained as an alternate path.
- One authoritative implementation per capability: one native management listener, one OIDC browser flow, one versioned UserIdentity registry, one frontend source tree, one server release flow and one static-asset input contract. No duplicate DTOs, wrappers, compatibility shims, alternate branches or copied parallel implementations.
