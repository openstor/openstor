# Client SDK / Dashboard Plan v4 - Simplicity Amendments

This document amends `client-sdk-dashboard-v2.md` and
`client-sdk-dashboard-v3.md`. Together they form the final plan. The guiding
rule is explicit: greenfield means no legacy configuration contracts, no
compatibility modes, and no names retained only to reduce migration work.

## 1. Dashboard is a fully independent application

The v2 decision to preserve local CLI alias mode is reversed.

Delete, rather than migrate:

- `local` authentication profile and its CLI-alias-backed backend
- reading `$HOME/.openstor-cli/config.json` or any CLI alias file
- `OPENSTOR_CLI_CONFIG_DIR`, `OPENSTOR_CLI_HOST_*`,
  `OPENSTOR_CLI_ADMIN_*`, and `OPENSTOR_CLI_SHARE_URL*` handling
- `--alias`, CLI `--config-dir`, and one-time local login-code startup flow
- local-profile-only backend/session/preference branches and their acceptance
  profiles

There is no CLI/dashboard configuration-file contract and no shared golden
alias fixture requirement (v2 R4 is removed).

Dashboard supports exactly two authentication profiles:

- `native`: independent IAM users over HTTPS
- `oidc`: independent OIDC/STS users over HTTPS

This is not a feature reduction forced by packaging; it removes a second
configuration system, a second identity model, and a cross-repository file
contract. Local development uses the same native profile with a development
CA/certificate, not a hidden root-backed alias session. The CLI remains the
zero-setup tool for terminal-only local work.

All dashboard-owned environment variables use `OPENSTOR_DASHBOARD_*`.
Configuration is explicit flags/env: S3 and Admin URLs, independent CA files,
browser TLS certificate/key, public URL, session/write/sharing/archive limits,
and OIDC settings. Secrets are file-backed where already required; no partial
credential pair silently becomes anonymous.

Default dashboard data directory is `$HOME/.openstor-dashboard` (or an
explicit `--data-dir`), with private permissions. Cookie names, archive
prefix and SDK AppName use the dashboard names already specified in v2.

## 2. Dashboard repository structure is simplified

Use repository-local domain names instead of preserving console-era package
names:

```text
cmd/dashboard/           process configuration, listeners and lifecycle
internal/server/         browser HTTP server and sessions (former internal/console)
internal/api/            backend interfaces (former internal/consoleapi)
internal/storageclient/  SDK-backed S3/Admin implementation
internal/oidc/           OIDC login/session helpers
web/                     embedded UI assets (or internal/server/web if embed
                         locality makes that simpler; choose one, not both)
buildscripts/            Go/JS/real-server acceptance
docs/, deploy/           current guides and recipes
```

`internal/dashboard` and `internal/dashboardapi` from earlier drafts are not
used; the repository name already supplies that context. Package import rules
remain those in v2: SDK + third-party only, never server or CLI modules.

## 3. Remaining console-era product names are cleaned up

- The built-in full-access IAM policy `consoleAdmin` is renamed `admin` in
  server defaults, SDK policy constants, CLI/dashboard choices, tests and
  current documentation. No mapping or legacy policy-name fallback is added.
- Server Admin listener flags remain `--admin-address` and
  `--admin-certs-dir` as already decided.
- CLI terminal printing moves to a CLI-owned `internal/term` package instead
  of retaining the server `pkg/console` name.
- `ConsoleLogger` and `admin:ConsoleLog` retain their names because they
  describe terminal/log streaming, not the browser product. This is accurate
  domain terminology, not a compatibility exception.

No additional policy-package reorganization is introduced: v3's SDK
`pkg/iampolicy` plus `pkg/iampolicy/condition` remains the single shared
document model, and server bucket/IAM evaluators consume it. SDK
`pkg/admin`, `pkg/admin/health`, and `pkg/auth` are unchanged.

## 4. Acceptance and documentation consequences

- Dashboard real-server acceptance runs native and OIDC profiles only;
  local-alias scenarios are deleted rather than rewritten into another
  compatibility mode. Native HTTPS must cover the storage/settings/features/
  relationship-IAM cases previously exercised through local mode.
- Compose/deployment examples contain only server, dashboard and optional
  IdP; there is no CLI-init container and no shared CLI config volume.
- Website quickstarts distinguish three paths clearly: CLI for terminal,
  native dashboard for independent IAM users, OIDC dashboard for enterprise
  login. Development certificate setup is documented as a first-class flow.
- Release evidence no longer checks CLI/dashboard alias compatibility. It
  still enforces source commits, SDK pin equality, binary/image identity and
  all required native/OIDC/browser profiles.

Implementation details confirmed by the final agy review: the
`$HOME/.openstor-dashboard` default applies to both native and OIDC hosts,
`--session-ttl` is supported in both profiles, and `storageclient` rejects
partial access-key/secret-key pairs explicitly rather than constructing an
anonymous client.

All other v2/v3 decisions, including CI-safe migration order and draft-based
triple release acceptance, remain unchanged. Final agy verdict for v4:
APPROVE (`client-sdk-dashboard-review-agy-v4.md`).
