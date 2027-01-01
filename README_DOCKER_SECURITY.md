# Container credentials and secure startup

OpenStor release images run the server with `openstor server` and require explicit root credentials. Missing, partial, default, or conflicting credential configuration fails before the server starts.

## Credentials

Use `OPENSTOR_ROOT_USER` and `OPENSTOR_ROOT_PASSWORD`, or the corresponding `_FILE` variants. Each value can come independently from its environment variable or `_FILE`; a nonempty environment value and an existing `_FILE` for the same variable are an error. Secret files must be readable regular nonempty files. Errors never print secret values. Trailing newlines are removed.

`OPENSTOR_KMS_MASTER_KEY` (or `OPENSTOR_KMS_MASTER_KEY_FILE`) supplies the optional local master key for SSE-S3. External KMS and SSE-KMS are not supported and are rejected by the server. Legacy `OPENSTOR_ACCESS_KEY`/`OPENSTOR_SECRET_KEY` names are not read.

Only an isolated local demo may set `OPENSTOR_ALLOW_DEFAULT_CREDENTIALS=1` to allow the default pair; it prints a warning and must bind to loopback. An incomplete pair remains an error even with this opt-in. `--help` and `--version` need no credentials.

## Secure Compose profile

The profile runs as a fixed numeric non-root user, drops capabilities, prevents privilege escalation, uses a read-only root filesystem plus a bounded temporary filesystem, and binds S3 and the Admin/Console management listener to loopback only. A host reverse proxy can use `127.0.0.1:9000` for S3 and `127.0.0.1:9001` for the management listener when enabled. A containerized proxy should share a private Docker network with OpenStor; its own loopback is not the host. Do not publish the Admin/Console endpoint to the public Internet. Browser access uses the Console embedded in the server management listener (`--console-address`) at `http://127.0.0.1:9001/openstor/console/`; the Compose file supplies loopback defaults for `OPENSTOR_CONSOLE_PUBLIC_URL` and `OPENSTOR_CONSOLE_S3_PUBLIC_URL`. Set those same environment variables to override either origin. Non-loopback deployments must override both with HTTPS origins and configure trusted-proxy HTTPS termination or direct TLS.

```sh
export OPENSTOR_IMAGE='ghcr.io/openstor/openstor:YOUR_REVIEWED_RELEASE'
export OPENSTOR_ROOT_USER='your-admin-name'
export OPENSTOR_ROOT_PASSWORD_PATH="$PWD/secrets/root-password"
export OPENSTOR_DATA_DIR="$PWD/data"
export OPENSTOR_UID=10001 OPENSTOR_GID=10001
install -d -m 0700 secrets
mkdir -p data
# Create a strong password in secrets/root-password, readable by the container UID/GID.
sudo chown 10001:10001 data secrets/root-password
sudo chmod 0700 data
sudo chmod 0400 secrets/root-password
docker compose -f docker-compose.secure.yml up -d
```

Ensure mounted files are readable by the numeric container user; do not rely on Compose uid/gid remapping. Do not recursively change ownership of production volumes without an ownership plan. Test backup, restore, and upgrades before storing irreplaceable data. This profile is not high availability.
