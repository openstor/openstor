# Client SDK / Dashboard Plan v3 - Final Amendments

This document amends `client-sdk-dashboard-v2.md`; together they are the final
implementation plan. It resolves the three remaining findings in
`client-sdk-dashboard-review-agy-v2.md`. All other v2 content is unchanged.

## 1. CLI CI and compatibility metadata after dropping the server module

`openstor-cli` integration jobs must no longer locate server source through
`go list -m github.com/openstor/openstor` (`.github/workflows/go.yml`,
`test-console-integration.py`, `test-lifecycle-transition-integration.py`,
`test-maintenance.py`, and related identity tests).

Replacement contract:

- CI explicitly checks out `openstor/openstor` at the tested commit into a
  sibling directory and passes `OPENSTOR_SERVER_SOURCE_DIR` (or the existing
  harness's explicit `--server` binary/source argument) to integration
  harnesses. The server is built from that checkout; no Go module requirement
  is used as a source locator.
- `openstor-cli/go.mod` contains only the SDK and normal client dependencies.
  Build-info/identity assertions require the SDK module and no server module.
- `buildscripts/build-release.py`, `docs/compatibility.json`,
  `verify-release-boundaries.py`, `test_console_identity.py`,
  `test_release_build.py`, and `test_release_promotion.py` distinguish two
  independent values: `openstor_sdk` = the Go SDK pseudo-version required by
  the CLI; `openstor_source` = the server commit used only for compatibility
  testing/release evidence. The latter comes from release metadata or the
  explicit checkout, never from `go version -m` on the CLI binary.
- Release evidence verifies SDK pin equality across server/CLI/dashboard and
  records the tested server source separately.

## 2. One shared policy document/condition model, one server evaluator

Section 2.2 of v2 is refined to avoid duplicating condition parsers and to
keep evaluation off the JSON hot path.

SDK additions:

- `pkg/iampolicy`: `Policy`, `Statement`, action/resource sets, `ID`,
  `Effect`, full parse/validate/canonicalization/`Equals`/`Clone`/`Merge`.
- `pkg/iampolicy/condition`: the shared condition document AST, all condition
  operator/key parsers and validators, and exported read-only typed accessors
  for operator name, key and parsed values. No request evaluation and no
  server claim/context code.

Server changes:

- `pkg/iam/policy` and `pkg/bucket/policy` consume these SDK document types;
  their duplicate document structs, condition parsers and validators are
  deleted. There is exactly one copy of the 23 condition parsers and the
  condition-key definitions.
- Server-only authorization (`Args`, claims extraction, `IsAllowed`, resource
  matching and condition evaluation) becomes functions/wrappers over the SDK
  document AST using the exported read-only accessors. No JSON round-trip or
  re-parsing is introduced in request evaluation.
- Bucket-policy evaluation and IAM-policy evaluation share the same server
  condition evaluator; the SDK's existing bucket-policy `pkg/policy` remains
  otherwise unchanged.
- Golden policy JSON tests, canonicalization/Merge tests, and the complete
  server authorization suite must show identical acceptance and decisions.

This keeps the SDK free of server evaluation while ensuring both server
policy domains and all clients share one document implementation.

## 3. SDK identifier disambiguation

The move into `pkg/admin` uses explicit names instead of collisions:

| Source | SDK name |
| --- | --- |
| `pkg/bandwidth.Report` / `Details` | `admin.BandwidthReport` / `admin.BandwidthDetails` |
| `pkg/trace.Info` and related types | `admin.TraceInfo` and corresponding `Trace*` names |
| `internal/clienttransport.New` | `admin.NewTransport` |
| endpoint/CA/normalization helpers | `admin.ValidateAdminEndpoint`, `admin.LoadCAFile`, `admin.GetRootCAs`, `admin.NormalizeAdminRequest`, `admin.NormalizeAdminResponse` |
| existing `madmin.New` | remains `admin.New` |

Server and CLI imports are rewritten to these names in the same change; no
type/function alias packages are retained. Health DTOs remain isolated in
`pkg/admin/health` as specified in v2.
