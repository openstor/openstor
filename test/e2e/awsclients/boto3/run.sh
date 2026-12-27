#!/usr/bin/env bash
set -euo pipefail
SOURCE="${BASH_SOURCE[0]}"
while [ -L "$SOURCE" ]; do
  DIR="$(cd -P "$(dirname "$SOURCE")" && pwd)"
  SOURCE="$(readlink "$SOURCE")"
  [[ "$SOURCE" != /* ]] && SOURCE="$DIR/$SOURCE"
done
DIR="$(cd -P "$(dirname "$SOURCE")" && pwd)"
PYTHON="${E2E_BOTO3_PYTHON:-}"
if [ -z "$PYTHON" ] && [ -x /opt/awsclients/venv/bin/python ]; then
  PYTHON=/opt/awsclients/venv/bin/python
fi
if [ -z "$PYTHON" ]; then
  PYTHON=python3
fi
exec "$PYTHON" "$DIR/client.py" "$@"
