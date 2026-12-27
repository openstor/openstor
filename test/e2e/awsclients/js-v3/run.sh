#!/usr/bin/env bash
set -euo pipefail
SOURCE="${BASH_SOURCE[0]}"
while [ -L "$SOURCE" ]; do
  DIR="$(cd -P "$(dirname "$SOURCE")" && pwd)"
  SOURCE="$(readlink "$SOURCE")"
  [[ "$SOURCE" != /* ]] && SOURCE="$DIR/$SOURCE"
done
DIR="$(cd -P "$(dirname "$SOURCE")" && pwd)"
if [ -n "${E2E_CLIENT_CACERT:-}" ]; then
  export NODE_EXTRA_CA_CERTS="$E2E_CLIENT_CACERT"
fi
exec node "$DIR/client.mjs" "$@"
