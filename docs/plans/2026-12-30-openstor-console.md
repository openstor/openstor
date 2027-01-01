# OpenStor Console Implementation Plan

**Design:** `../specs/2026-12-30-openstor-console-design.md`.
**Status:** APPROVED by agy final architecture/lifecycle review; OpenStor naming review corrections applied.
**Approach:** vertical, independently testable slices. The old in-process Console backend is not revived.

## Phase 0 — Contract inventory and executable baselines

### Task 0.1 — Freeze protocol and repository contracts

- Record the exact RustFS Console `v0.1.52` commit and Admin V3 endpoints used by retained pages.
- Inventory OpenStor S3/Admin/STS response schemas, permissions, topology limits and excluded features.
- Produce an endpoint mapping table: retained UI action → actual OpenStor API → required permission → tests.
- Preserve clean baselines from the design. Do not edit `openstor-kits`; record evidence.
- Create a temporary workspace only if needed for local multi-repository tests; remove it before completion.

Acceptance: no unowned endpoint is silently assumed compatible; RustFS V4/V5 and excluded features are explicitly out of scope.

## Phase 1 — Management listener and startup identity

### Task 1.1 — Rename management flags everywhere

Modify `openstor/cmd`, `internal/server`, entrypoint/tests, CLI/migrator harnesses, charts and current docs:

- `--admin-address` → `--console-address`.
- `--admin-certs-dir` → `--console-certs-dir`.
- Internal `AdminAddr`/`AdminCertsDir` and related startup names become `ConsoleAddr`/`ConsoleCertsDir` where they describe the listener.
- No aliases, fallback environment names or old flags.

Tests: help/entrypoint/startup negative tests, CLI/migrator harness build, chart render and docs contract tests.

### Task 1.2 — One native management listener

Modify `internal/server`, `internal/adminapi`, `internal/xhttp`:

- Add one native management-server lifecycle wrapper integrated with existing startup/shutdown.
- This phase serves only Admin, management health and `GET /openstor/console/runtime-config.json`; every other route remains a closed 404. Real OIDC routes arrive in Task 5.1 and static/SPA routes in Task 7.1, with no temporary stubs.
- The runtime bootstrap is unauthenticated, `Cache-Control: no-store`, and contains only validated public Admin/S3/STS origins, requested session duration, deployment identity and non-secret version/capability data.
- Delete the Fiber Admin adapter and single-port Admin fallback. S3 serves S3/STS/internode/health/metrics only.
- Preserve Admin SigV4, IAM, streaming, cancellation and error semantics.
- Add TLS/default-root/trusted-proxy fail-closed startup guards and exact public URL handling.

Tests: Admin full suite, no-Admin-on-S3 negative tests, listener bind conflicts, TLS/proxy failure cases, runtime bootstrap schema/no-secret checks, graceful shutdown, streaming/cancellation.

## Phase 2 — STS root support and lifetime contract

### Task 2.1 — Root-derived owner credentials

Modify `internal/s3api/sts-handlers.go`, `internal/iam`, `pkg/auth` and focused tests:

- Carry root owner information through `checkAssumeRoleAuth` into issuance.
- Skip root's ordinary inherited-policy lookup; do not add root to the IAM user map.
- Generate root child credentials with expiry, parent epoch and a random per-issuance SessionGeneration.
- Define a typed root branch in `GetUser`, `IsAllowed`/`IsAllowedSTS`, Admin authorization and service-account escalation checks. Do not use the generic `args.IsOwner` early return for a temporary child.
- Evaluate owner capability **AND** inline-policy positive-allow with explicit Deny and `IsOwner=false`/`DenyOnly=false` for every root S3/Admin/service-account sub-policy check.
- Deny temporary/service-account reissuance and cover root Admin/service-account operations.

Tests: root/IAM login, root session-policy intersection, Admin/S3 authorization, service-account management, no synthetic root user, child reissuance denial.

### Task 2.2 — Unified lifetime bounds

Modify `internal/config/identity/openid/jwt.go`, STS handlers and `SetTempUser`:

- Default 3600 seconds; enforce 900–43200 seconds for all native AssumeRole calls.
- Reject out-of-range values with typed errors; document exact behavior.
- Enforce the same default/max on direct WebIdentity: omitted duration means 3600 seconds, not the ID token's unbounded remaining lifetime.
- Reject missing/sentinel/expired expiration at persistence.
- OIDC callback always supplies a bounded duration and final expiration is capped by the ID token expiry.

Tests: omitted, 899, 900, 3600, 43200, 43201, 604800 seconds, malformed durations, OIDC long-lived token and direct modified-client requests.

## Phase 3 — Parent epoch, active cap and cleanup

### Task 3.1 — Versioned identity and parent-scoped mutation protocol

Modify IAM issuance, persistence, caches and parent mutation paths:

- Extend the existing versioned internal `UserIdentity` used by persistence, `iamUsersMap`, IAMStorageAPI, startup/lazy/peer loads and authorization. It carries wire credentials, `CredentialKind`, `ParentKind` (`root`, `iam`, `oidc`), the parent's `ParentEpoch`, per-issuance `SessionGeneration` and OIDC `ProviderRevision`. It is not another credential registry.
- Generate a random SessionGeneration for every issuance and persist/sign it in both the temporary credential identity and mapped-policy record. Exact delete/compensation matches access key + SessionGeneration.
- Use `ObjectLayer.NewNSLock` with a hashed parent key for local/distributed serialization, explicitly acquiring/releasing it with timeout and returned context.
- Root uses one epoch metadata record in the existing IAM config namespace; native parents keep ParentEpoch in their versioned identity record.
- Revalidate parent secret/status/epoch before persistence and before returning success. Rotate epoch on parent secret/status/delete/recreate/incident revocation. Delete/recreate always assigns a fresh random epoch even when the recreated access key, secret and policies are identical.
- OIDC records use a typed parent kind and ProviderRevision instead of being treated as native parents. Every provider configuration change rotates that ProviderRevision and propagates it through the same mutation revision/peer-notification path.
- Every mutation and peer notification carries an IAMRevision. Receivers advance it only monotonically; stale snapshots/reloads cannot republish an older revision.

Tests: identity round trips through save/load/lazy/peer/full load, forced key reuse with delayed old SessionGeneration messages, and pause-after-authentication races with parent rotation/disable/delete/revoke on two peers.

### Task 3.2 — Active-session cap

- Count authoritative unexpired temporary credential records per parent under the same distributed lock.
- Default cap 64, bounded configuration range; generic STS API and Console share it.
- Reject excess with typed retryable limit error; no eviction.
- Purge expired entries before admission and free capacity on exact/parent revocation.

Tests: concurrent multi-peer logins at/beyond cap, independent parents, normal tabs, cap release, restart and peer failures.

### Task 3.3 — Generation-checked cleanup and partial-write compensation

- One idempotent purge helper covers identity, mapped policy, `iamUsersMap`, and `iamUserPolicyMap`.
- Compensate policy-only issuance failures exactly by SessionGeneration; never delete a successor's state.
- Snapshot/merge captures an IAMRevision plus parent epoch/SessionGeneration before and after the authoritative read. Intervening mutation/invalidation discards and retries the affected snapshot.
- Missing-entry purge and compensation acquire the parent lock and re-read authoritative state before deleting. A time grace may reduce work but never establishes correctness.
- Startup omits expired identities even when disk deletion fails.
- Add cleanup backlog/failure observability and retry, without claiming a hard physical-deletion deadline.

Tests: failure after each save/delete/list operation, stale pre-delete snapshot merging after acknowledged revocation, delayed policy-first issuance, restart, cached expiry and retry after recovery.

## Phase 4 — Revocation and peer invalidation

### Task 4.1 — Exact-self and parent-wide revocation

Modify `internal/iam`, `internal/adminapi`, `internal/server/notification.go`, peer hooks and SDK client only if needed:

- `POST /openstor/admin/v3/revoke-tokens/self`: authenticated temporary child revokes only itself, with full-session verification and no broad Admin permission.
- `POST /openstor/admin/v3/revoke-tokens/{provider}`: separately authorized parent/provider-wide revocation.
- One primitive removes exact identity/mapped policy from disk and memory with idempotent partial-failure handling.
- Secret rotation, disable/delete and incident response use the same primitive and epoch protocol.

Tests: two tabs A/B, logout A leaves B valid, non-admin exact-self success, cross-user denial, parent-wide authorization, revoked key rejected on every peer.

### Task 4.2 — Peer delete/tombstone protocol and partition semantics

- Add access-key+SessionGeneration invalidation messages and handlers, with parent epoch/ProviderRevision where applicable.
- Missing durable records still purge cached temporary identity/mapped policy; regular/service entries are untouched.
- Aggregate peer errors with bounded timeout/retry and idempotent retries.
- Prevent delayed older messages from deleting newer generations, including forced key reuse under the same parent epoch and identical policy text.
- Specify the consistency model: healthy synchronized peers revoke immediately; a partitioned peer may accept a cached unexpired session only until reconciliation or original expiry. Failed authoritative lock/read/quorum denies the request. Do not claim immediate global revocation or add a distributed lock to every S3 authorization.

Tests: real two-node revoke propagation, peer down/restart, notification failure/retry, missing durable record, out-of-order messages, forced key reuse, same-key non-STS preservation and partitioned-peer stale acceptance followed by reconciliation.

## Phase 5 — OIDC browser authentication

### Task 5.1 — Management OIDC transaction flow

- Auth Code + PKCE S256, state, nonce, exact redirect, single-use expiring transaction bound to fixed public origin.
- Validate exchanged ID token signature/issuer/audience/azp/nonce/time before STS WebIdentity.
- Apply the same issuer/audience validation to direct WebIdentity.
- Derive namespaced virtual parent from validated issuer/client/subject; ignore external parent claims. Persist a typed OIDC parent kind, provider ID and ProviderRevision in the existing identity record and signed claims.
- Update `GetUser`, `IsAllowedSTS`, cap accounting and revocation for OIDC parents; never treat the virtual parent as a native IAM user or native root.
- Return STS credentials once through a fragment immediately removed from browser history.
- Exact-self logout via `revoke-tokens/self` and local credential cleanup. RP-initiated logout is not implemented (explicit non-goal); IdP-initiated revocation is handled by Back-Channel Logout (Task 5.2).

### Task 5.2 — OIDC Back-Channel Logout 1.0 (required, not deferred)

- Implement `POST /openstor/console/api/oidc/backchannel-logout/{provider}` with bounded form parsing and rate limits. The Logout Token is the authentication proof; no browser Cookie or Admin signature is required.
- Validate trusted algorithm/JWKS, exact issuer, OpenStor audience, `iat`/short-lived `exp`, required `jti`, an `events` JSON object whose `http://schemas.openid.net/event/backchannel-logout` member exists and whose value is also a JSON object, and absence of `nonce`. Accept optional `typ=logout+jwt` without requiring it. Reject null, scalar and array event-member values before any revocation or replay commit.
- Support `sub`, `sid`, and both. Persist optional `sid` and issuance timestamp in the existing OIDC `UserIdentity`; derive the same virtual parent used at issuance. Unknown sessions are idempotent success.
- Enumerate matching records in the existing OIDC `UserIdentity` registry using the validated provider plus `sub`-derived virtual parent and/or `sid`, then apply the issuance-time predicate. Call only the exact access-key + `SessionGeneration` purge and peer-invalidation primitive for each selected record. Back-Channel Logout **must not invoke parent/provider-wide revocation or rotate `ParentEpoch`/`ProviderRevision`**. A delayed token cannot revoke a newer login, another subject or a nonmatching `sid`.
- Add a bounded expiring `jti` replay cache propagated through the existing IAM mutation/notification path. It is replay metadata, not a second session registry.
- Return `200` with `partial: false` only after local purge, peer invalidation and `jti` replay commit all succeed (`duplicate: true, partial: false` for retries of an already-committed `jti`); `400` for invalid `logout_token`/request; `405` (`Allow: POST`) for non-POST; `429` (`Retry-After: 1`) on per-IP rate limit; and `503` with `Retry-After: 1` and `partial: true` for in-flight `jti`, transient local purge or peer invalidation failures without committing replay (spec §5.1 is authoritative; always `Cache-Control: no-store`). Retain every historical provider validation profile (issuer, client/audience, algorithms and JWKS) until no identity issued under that revision can remain unexpired, plus the accepted Logout Token expiry/clock-skew window (at least 43200 seconds plus that window after each disable/revision). Recency/capacity eviction cannot shorten this. Historical profiles authorize revocation only, never issuance or current `ProviderRevision` authorization.

Tests: wrong issuer/audience/nonce/state/redirect/PKCE/replay, root/parent collisions, provider disable, URL cleanup, real-browser OIDC flow, valid `sub`/`sid` back-channel logout, invalid event/nonce/expired token and null/scalar/array event-member values, `jti` replay across peers, delayed-token/newer-login, sibling-subject and nonmatching-sid preservation, idempotent repeat, partial peer failure and provider-disabled old-session revocation after history churn.

## Phase 6 — Frontend fork and feature adaptation

### Task 6.1 — Initialize the pure frontend repository

- Start active `console` main from `rustfs/console` `v0.1.52` commit `dea797f2e4e38a1295a9612aef96d7b9d3dacda7`; archive old Go Dashboard history outside the active product.
- Preserve licenses/provenance and record modifications.
- Remove all Go backend/build/release/deploy/service-image code from the active tree.
- Rebrand to OpenStor, `/openstor/console`, `/openstor/admin/v3` and `OPENSTOR_*`; remove RustFS runtime/product references without deleting attribution.

Tests: no Go backend, no old service/env/image references, lockfile sync, type-check/lint/unit tests, license/provenance checks.

### Task 6.2 — Runtime bootstrap, session lifecycle and CORS client behavior

- Await `/openstor/console/runtime-config.json` before constructing STS/S3/Admin clients or presigners. Replace the upstream 43200-second fallback with the validated runtime `sessionDurationSeconds` (falling back to 3600 only when that duration is missing, malformed or out-of-range); missing/invalid Admin, S3 or STS endpoint origins or non-2xx bootstrap fetches reject fail-closed without caching the failed promise. Never use persistent preferences as authority.
- Native root owner credentials are memory-only and cleared on full document load/reload/session restore. Native IAM/OIDC use sessionStorage; persistent storage only for non-secret preferences.
- Implement exact-self best-effort logout and stale-session identity checks.
- Timer and request-time expiry cleanup, endpoint scoping and deployment-change cleanup.
- Configure exact public Admin/S3/STS endpoints and required preflight behavior. Allow HTTP only when both endpoints are validated literal-loopback URLs; require HTTPS otherwise.
- Implement the corresponding **server-side S3/STS CORS middleware**, not only frontend behavior: exact serialized Origin, required methods and complete SigV4/SDK request-header allowlist, minimal exposed response headers, `Vary: Origin`, and no reflection/wildcards or unnecessary cookie credentials.

Tests: one unchanged ZIP under two runtime configurations, root reload/restart behavior, native/OIDC session restore, tab replacement, logout revocation/offline failure, no persistent secrets, loopback HTTP and attacker origins.

### Task 6.3 — Retain supported features and delete unsupported surface

Retain buckets/objects/multipart/versions/IAM/settings/standard S3 Object Lock (retention and legal hold)/sharing/diagnostics supported by OpenStor. Do not retain per-bucket CORS editors (unimplemented on server) or event-hold pages (event hold, replication and ILM remain CLI/Admin/S3-owned).

Delete license, external KMS/KES/SSE, site federation/replication, vectors/table catalog, RustFS-only pool/migration operations, Admin V4/V5 calls and unsupported response schemas.

Tests: endpoint contract suite, capability/topology tests, permission-denied and failure cases, browser acceptance for every retained page, negative tests proving removed entries are absent.

## Phase 7 — Static build, embedding and release evidence

### Task 7.1 — Static asset build and OpenStor embedding

- Build static export with `basePath=/openstor/console` and package `openstor-console-<tag>.zip` with provenance.
- Add OpenStor asset pin with version/URL/SHA-256 and fail-closed fetch/extract validation.
- Only now mount the real embedded static/SPA handler on the existing management listener; no earlier placeholder route is needed.
- No floating latest in release builds.

Tests: bad SHA, unsafe path, missing index, missing asset, cached rebuild, `/openstor/console/` 200 HTML and static asset/SPA behavior.

### Task 7.2 — Release integration

- Record identical Console source commit/tag and asset SHA-256 for all platform builds in release manifest/evidence.
- Remove old Dashboard image, triple-dashboard runtime drafts/acceptance, standalone deployment and old Console release references.
- Keep OpenStor and CLI application release gates coherent; Console is a static build input, not a third runtime application.

Tests: release Python suites, manifest/preflight/promotion evidence, no Dashboard/GHCR runtime image references, no old triple-gate references.

## Phase 8 — Deployment, consumers and documentation

### Task 8.1 — Charts

- One StatefulSet with opt-in Console management listener and dedicated pod-0-pinned Service when replicas × pools > 1.
- Update values, templates, NOTES/README/tests to `--console-address`/`--console-certs-dir`.
- No separate Dashboard deployment/image/bootstrap; no old admin flags.

Tests: helm lint/template, default/selfSigned/existingSecret renders, pod pinning, negative configuration tests.

### Task 8.2 — CLI, migrator, SDK and website

- Keep `openstor-cli` as an independent command-line client with no Console support or participation in Console implementation. Limit its changes to mechanical `--console-address` renames in existing harnesses/help/Admin flows and compatibility documentation when required by the listener rename. Do not add Console pages, browser/OIDC login, frontend assets, Console APIs, Console-specific commands or Console release behavior.
- Update migrator E2E and refresh the final server pin after the server commit exists.
- Keep SDK/kits unchanged unless a typed revocation client is required; if changed, use verified pseudo-version pins and fresh-cache go.sum verification.
- Update EN/ZH website Console, login/STS lifecycle, CORS, deployment, limits, compatibility, release/provenance and removed-feature documentation.

Tests: CLI and migrator build/tests/real E2E, fresh-cache module verification where changed, website zola/link/docs contract tests.

### Task 8.3 — Unified S3/Admin endpoint CA configuration

Add the S3 counterpart to the existing Admin CA override, without changing the CLI's product boundary:

- Add `CAFile` to the S3 alias/client configuration alongside the existing `AdminCAFile`, plus `--ca`, `OPENSTOR_CLI_CA`, and `OPENSTOR_CLI_CA_<alias>`.
- Use identical precedence for S3 and Admin: command flag → alias environment variable → global environment variable → alias configuration → CLI global Root CAs.
- When no CA is selected by flag, alias environment, global environment, or alias configuration, use the CLI global Root CAs. Explicit CA material replaces the default for that endpoint; a selected CA that cannot be loaded or parsed is an error and never falls through to another source. The two settings never implicitly inherit from each other.
- Resolve CA material before client-cache lookup and include its fingerprint in cache keys so different CA configurations cannot incorrectly share an S3 or Admin client. Apply the selected CA to every HTTPS transport that supports it, or explicitly reject `CAFile` combined with an incompatible caller-supplied `Transport`; never silently ignore `CAFile`.
- During `alias set`, resolve and validate `--ca`, persist a stable absolute path as with `--admin-ca`, and pass it through both `BuildS3Config` and `probeS3Signature` before saving the alias. Invalid CA material must not save an alias or fall back to global roots.
- Preserve the existing Admin CA behavior and make the new S3 behavior symmetric. Do not add any Console functionality, connection types, browser/OIDC login, frontend assets or Console-specific commands.
- Update current CLI compatibility documentation and the matching website endpoint/TLS guidance in the same change.

Tests: default Root CA fallback, independent S3/Admin CA pools, shared CA, flag/alias-env/global-env/alias-config precedence, invalid path/empty/invalid PEM rejection with no lower-priority fallback, CA-aware cache isolation, explicit CA with compatible/incompatible custom transports, real TLS endpoints with different CAs, alias-set signature auto-probe with the selected CA, subsequent use of the persisted alias from another working directory, existing Admin CA regression, and no new Console behavior.

## Phase 9 — Final adversarial acceptance and cleanup

### Task 9.1 — Complete old-code and duplicate-implementation removal

Before declaring completion, perform a full consumer and ownership inventory and classify every old item as delete, move, rewrite or retain with evidence:

- Remove the entire old Go Dashboard/Console backend from the active `console` repository: `cmd/`, backend `internal/`, `go.mod`, `go.sum`, backend tests, `Dockerfile.release`, standalone deploy recipes, backend workflows and release scripts. Keep only the final frontend source/build/test/static-asset release files. Historical Git/backup material remains outside the active product and is never packaged.
- Remove the Fiber Admin adapter and single-port Admin fallback, old Dashboard-only routes/config, old UI/session code, old environment names, old release/triple-dashboard evidence, old deploy recipes and stale tests/documentation. Do not leave hidden routes, flags, alternate startup branches or compatibility shims.
- Retain only one native management listener, one OIDC browser flow, one versioned `UserIdentity` registry, one frontend source tree and one server release flow with one pinned static-asset input. Do not duplicate Admin DTOs, OIDC clients, revocation helpers, temporary-credential stores, web assets or release gates across repositories.
- `openstor-cli` remains only a CLI. No Console code, browser/OIDC support, frontend assets, Console API, Console-specific commands or Console release behavior may remain or be introduced.
- Run text/dependency/package-boundary scans for legacy identities, `OPENSTOR_DASHBOARD_*`, `openstor/dashboard`, `ghcr.io/openstor/dashboard`, old admin flags, `native-root`, `native-IAM`, `federated`, `SessionEpoch`, `SessionID`, `IdentityRecord`, `OPENSTOR_STS_*`, triple-dashboard release references and backend Go files in `console`. Historical documents/backups may be referenced only as read-only evidence, never as active product code.
- Verify the final dependency graph and package contracts: `go list -deps`, `go vet`, `go mod tidy` where applicable, package-boundary checks, `git diff --check`, and no unused compatibility types, wrappers or stale feature flags. Confirm that `openstor-cli` has no server-module dependency.
- Conduct a final architecture review proving that code, request paths, global state and dependencies actually decrease and that every capability has one authoritative implementation. A smaller file count alone is not evidence of a simpler architecture.

### Task 9.2 — Final verification

- Run focused normal/race suites for STS, IAM, Admin, S3, OIDC and listener code.
- Run real multi-peer issuance/revocation/epoch/SessionGeneration/cap tests, stale snapshot/merge, back-channel logout replay/revocation and partition/reconciliation failure injection.
- Run native/OIDC real-browser tests, CORS negative cases, standard Object Lock (retention/legal hold) and all retained feature flows, plus negative checks that per-bucket CORS and event-hold editors are absent.
- Verify no second Console backend, S3/Admin fallback, legacy flags/env, old Dashboard deployment/release flow or unsupported UI entry remains.
- Run release and deployment suites and record Console asset identity and licenses.
- Update AGENTS files to the final pure-frontend/embedded architecture.
- Delete temporary workspace/ledger files; commits are the durable record.
- Report every unexecuted browser, distributed, Docker, kind, GitHub or GHCR scenario as not verified.

## Definition of done

1. One native management listener serves Admin, static Console and OIDC; S3 has neither.
2. Browser uses short-lived STS credentials directly against real S3/Admin APIs; there is no proxy or second Console backend.
3. Root/IAM/OIDC issuance, expiry, exact-self revocation, parent-wide revocation, versioned epoch/SessionGeneration fencing, cap and cleanup work across peers and failure paths, with bounded partition behavior explicitly verified.
4. Root owner credentials are memory-only; other temporary credentials are session-only, with deterministic cleanup and no persistent long-term credentials.
5. The frontend contains only OpenStor-supported features, correct branding and Admin V3 contracts.
6. OpenStor builds embed one pinned, verified Console asset; there is no separate runtime service/image or floating release input.
7. Old Console/Dashboard code and release/deployment residue are completely removed, with no duplicate implementation, compatibility branch or stale dependency remaining. Final architecture review confirms the resulting structure is simpler and every capability has one authoritative implementation.
8. All claimed tests actually ran and every unexecuted scenario is explicitly listed as not verified.
