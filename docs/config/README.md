# OpenStor configuration

OpenStor server configuration is loaded from the local config file under `.openstor.sys/config/config.json` or from `OPENSTOR_*` environment variables. Unknown configuration subsystems or invalid keys fail explicitly instead of being ignored.

Supported configuration subsystems include:

- `region`, `credentials`, `api`, `storage_class`, `compression`
- `identity_openid`
- `logger_webhook`, `audit_webhook`
- `notify_webhook` (Webhook only)
- `heal`, `scanner`

Retained environment variables use the `OPENSTOR_*` prefix. Removed legacy aliases and configuration migrations are not accepted. SSE-KMS, external KMS, Gateway, LDAP, OPA, etcd/DNS federation, Disk Cache, SigV2, and non-Webhook notification drivers are not part of OpenStor.

The management listener is configured with `--address` and optionally `--console-address`; its API is served at `/openstor/admin/v3/...`. See the [project README](../../README.md) for startup examples.
