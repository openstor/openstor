#!/usr/bin/env bash
# Four-node distributed Erasure E2E test for all S3 API routes plus reusable Mint harnesses.
set -euo pipefail

if [ -n "${E2E_WORK_DIR:-}" ]; then
  WORK_DIR="$E2E_WORK_DIR"
  mkdir -p "$WORK_DIR"
  WORK_DIR="$(cd "$WORK_DIR" && pwd)"
elif [ -d /work ] && [ -w /work ]; then
  WORK_DIR="/work"
else
  WORK_DIR="/tmp/openstor-e2e-work"
  mkdir -p "$WORK_DIR"
fi
MOUNT_ROOT="/mnt/openstor-e2e"
BACKING_DIR="$WORK_DIR/backing"
REPORT_DIR="$WORK_DIR/artifacts"
CERT_DIR="$WORK_DIR/certs"
LOG_DIR="$WORK_DIR/logs"
PID_DIR="$WORK_DIR/pids"
HOME_ROOT="$WORK_DIR/homes"

OPENSTOR_BIN="${OPENSTOR_BIN:-openstor}"
DRIVER_BIN="${E2E_DRIVER_BIN:-openstor-e2e-driver}"
GO_V2_RUNNER="${E2E_GO_V2_RUNNER:-openstor-e2e-aws-go-v2}"
MINT_ROOT_DIR="${MINT_ROOT_DIR:-/mint}"
# Reuses Mint's runner with the harnesses compatible with OpenStor's product
# boundary: aws-sdk-go has no S3 Select test, and the TLS harness pins TLS 1.2
# when checking cipher suites and curves. The pinned openstor-sdk functional
# suite still contains an incompatible PresignHeader assertion and is therefore
# not a blocking E2E harness.
MINT_HARNESSES="${E2E_MINT_HARNESSES:-aws-sdk-go healthcheck security versioning}"

ROOT_USER="${E2E_ROOT_USER:-e2euser}"
ROOT_PASSWORD="${E2E_ROOT_PASSWORD:-e2epassword123}"
MASTER_KEY_ID="e2e-master-key"
MASTER_KEY_HEX="6368616e676520746869732070617373776f726420746f206120736563726574"
WEBHOOK_PORT="${E2E_WEBHOOK_PORT:-18080}"
WEBHOOK_ADDR="127.0.0.1:$WEBHOOK_PORT"
WEBHOOK_TOKEN="e2e-token"

detect_cert_host() {
  local host=""
  if [ -f /.dockerenv ] || [ -f /run/.containerenv ] || [ -n "${KUBERNETES_SERVICE_HOST:-}" ]; then
    host="$(ip -4 -o addr show scope global 2>/dev/null | awk '{split($4, a, "/"); print a[1]; exit}')"
    if [ -z "$host" ] || [[ "$host" == 127.* ]]; then
      echo "unable to determine a non-loopback container IPv4 address" >&2
      return 1
    fi
  else
    host="127.0.0.1"
  fi
  printf '%s' "$host"
}
CERT_HOST="${E2E_CERT_HOST:-$(detect_cert_host)}"
ENDPOINT="https://$CERT_HOST:9001"

PIDS=()
LOOPS=()

redact_file() {
  local source=$1 target=$2
  sed -e "s|$ROOT_PASSWORD|<redacted>|g" \
    -e "s|$MASTER_KEY_HEX|<redacted>|g" \
    -e "s|$WEBHOOK_TOKEN|<redacted>|g" "$source" > "$target"
}

cleanup() {
  local rc=$?
  set +e
  if [ "$rc" -ne 0 ]; then
    mkdir -p "$REPORT_DIR/logs"
    for f in "$LOG_DIR"/*; do
      [ -f "$f" ] || continue
      redact_file "$f" "$REPORT_DIR/logs/$(basename "$f")"
    done
    for f in "$REPORT_DIR"/logs/*; do
      [ -f "$f" ] || continue
      echo "=== $(basename "$f") ===" >&2
      tail -n 120 "$f" >&2
    done
    if [ -f "$REPORT_DIR/mint.out" ]; then
      redact_file "$REPORT_DIR/mint.out" "$REPORT_DIR/logs/mint.out"
      echo "=== mint.out ===" >&2
      tail -n 120 "$REPORT_DIR/logs/mint.out" >&2
    fi
    chmod -R a+rX "$REPORT_DIR" 2>/dev/null || true
  fi
  for pid in "${PIDS[@]:-}"; do
    [ -n "$pid" ] && kill "$pid" 2>/dev/null
  done
  for pid in "${PIDS[@]:-}"; do
    [ -n "$pid" ] && wait "$pid" 2>/dev/null
  done
  for d in 1 2 3 4; do
    mountpoint -q "$MOUNT_ROOT/disk$d" 2>/dev/null && umount "$MOUNT_ROOT/disk$d"
  done
  for loop in "${LOOPS[@]:-}"; do
    [ -n "$loop" ] && losetup -d "$loop" 2>/dev/null
  done
}
trap cleanup EXIT

log() { printf '[e2e] %s\n' "$*"; }
fail() { printf '[e2e] ERROR: %s\n' "$*" >&2; exit 1; }

wait_http() {
  local url=$1 attempts=${2:-90} i=0
  while [ "$i" -lt "$attempts" ]; do
    if curl -fsS --cacert "$CERT_DIR/public.crt" "$url" >/dev/null 2>&1; then
      return 0
    fi
    i=$((i + 1))
    sleep 1
  done
  return 1
}

wait_plain_http() {
  local url=$1 attempts=${2:-50} i=0
  while [ "$i" -lt "$attempts" ]; do
    if curl -fsS "$url" >/dev/null 2>&1; then
      return 0
    fi
    i=$((i + 1))
    sleep 0.1
  done
  return 1
}

prepare_workdir() {
  rm -rf "$BACKING_DIR" "$REPORT_DIR" "$CERT_DIR" "$LOG_DIR" "$PID_DIR" "$HOME_ROOT" "$MOUNT_ROOT"
  mkdir -p "$BACKING_DIR" "$REPORT_DIR" "$CERT_DIR/CAs" "$LOG_DIR" "$PID_DIR" "$HOME_ROOT" "$MOUNT_ROOT"
  chmod 0700 "$CERT_DIR"
}

setup_tls() {
  local san="IP:$CERT_HOST"
  if [ "$CERT_HOST" != "127.0.0.1" ]; then
    san="$san,IP:127.0.0.1"
  fi
  openssl req -x509 -newkey rsa:2048 -nodes \
    -keyout "$CERT_DIR/private.key" -out "$CERT_DIR/public.crt" \
    -days 2 -subj "/CN=$CERT_HOST" \
    -addext "subjectAltName=$san" >/dev/null 2>&1
  cp "$CERT_DIR/public.crt" "$CERT_DIR/CAs/public.crt"
  chmod 0644 "$CERT_DIR/public.crt" "$CERT_DIR/CAs/public.crt"
  chmod 0600 "$CERT_DIR/private.key"
}

setup_loop_devices() {
  log "creating four loop devices and ext4 filesystems"
  for i in 1 2 3 4; do
    img="$BACKING_DIR/disk$i.img"
    truncate -s 1G "$img"
    loop=$(losetup --find --show "$img")
    LOOPS+=("$loop")
    mkfs.ext4 -q -F "$loop"
    mkdir -p "$MOUNT_ROOT/disk$i"
    mount -o noatime "$loop" "$MOUNT_ROOT/disk$i"
  done
  local devs="" dev other
  for i in 1 2 3 4; do
    dev=$(stat -c '%d' "$MOUNT_ROOT/disk$i")
    for other in $devs; do
      [ "$dev" != "$other" ] || fail "loop mounts do not have distinct backing devices"
    done
    devs="$devs $dev"
  done
  log "four distinct loop mounts ready at $MOUNT_ROOT/disk1..4"
}

start_webhook() {
  E2E_WEBHOOK_TOKEN="$WEBHOOK_TOKEN" \
    "$DRIVER_BIN" webserver "$WEBHOOK_ADDR" > "$LOG_DIR/webhook.log" 2>&1 &
  local pid=$!
  PIDS+=("$pid")
  echo "$pid" > "$PID_DIR/webhook.pid"
  wait_plain_http "http://$WEBHOOK_ADDR/health" || fail "webhook receiver did not start"
}

start_node() {
  local n=$1
  local port=$((9000 + n))
  local console_port=$((9100 + n))
  local home="$HOME_ROOT/node$n"
  mkdir -p "$home"
  HOME="$home" \
  OPENSTOR_ROOT_USER="$ROOT_USER" \
  OPENSTOR_ROOT_PASSWORD="$ROOT_PASSWORD" \
  OPENSTOR_KMS_MASTER_KEY="$MASTER_KEY_ID:$MASTER_KEY_HEX" \
  OPENSTOR_NOTIFY_WEBHOOK_ENABLE=on \
  OPENSTOR_NOTIFY_WEBHOOK_ENDPOINT="http://$WEBHOOK_ADDR/hook" \
  OPENSTOR_NOTIFY_WEBHOOK_AUTH_TOKEN="$WEBHOOK_TOKEN" \
    "$OPENSTOR_BIN" server --quiet --certs-dir "$CERT_DIR" \
      --address "$CERT_HOST:$port" \
      --console-address "$CERT_HOST:$console_port" \
      "https://$CERT_HOST:9001$MOUNT_ROOT/disk1" \
      "https://$CERT_HOST:9002$MOUNT_ROOT/disk2" \
      "https://$CERT_HOST:9003$MOUNT_ROOT/disk3" \
      "https://$CERT_HOST:9004$MOUNT_ROOT/disk4" \
      > "$LOG_DIR/openstor-node$n.log" 2>&1 &
  local pid=$!
  PIDS+=("$pid")
  echo "$pid" > "$PID_DIR/openstor-$n.pid"
}

start_cluster() {
  local n
  for n in 1 2 3 4; do
    start_node "$n"
  done
}

wait_node_ready() {
  local n=$1
  local port=$((9000 + n))
  wait_http "https://$CERT_HOST:$port/openstor/health/ready" 90 || fail "node $n did not become ready"
}

wait_cluster_ready() {
  local n
  for n in 1 2 3 4; do
    wait_node_ready "$n"
  done
}

stop_node() {
  local n=$1
  local file="$PID_DIR/openstor-$n.pid"
  [ -f "$file" ] || return 0
  local pid
  pid=$(cat "$file")
  if kill -0 "$pid" 2>/dev/null; then
    kill "$pid" 2>/dev/null || true
    tail --pid="$pid" -f /dev/null 2>/dev/null || true
  fi
  rm -f "$file"
}

rolling_restart_cluster() {
  local n
  for n in 4 3 2 1; do
    log "rolling restart node $n"
    stop_node "$n"
    start_node "$n"
    wait_node_ready "$n"
  done
}

resolve_server_commit() {
  local openstor_path="$OPENSTOR_BIN" explicit="${E2E_SERVER_COMMIT:-}" commit=""
  if [[ "$openstor_path" != */* ]]; then
    openstor_path="$(command -v "$openstor_path" 2>/dev/null || true)"
  fi
  if [ -n "$explicit" ]; then
    commit="$explicit"
  elif [ -f /opt/openstor-e2e/buildinfo/server-commit ]; then
    commit="$(tr -d '[:space:]' < /opt/openstor-e2e/buildinfo/server-commit)"
  elif [ -f "$(dirname "$0")/buildinfo/server-commit" ]; then
    commit="$(tr -d '[:space:]' < "$(dirname "$0")/buildinfo/server-commit")"
  elif [ -n "$openstor_path" ] && command -v go >/dev/null 2>&1; then
    local buildinfo
    buildinfo="$(go version -m "$openstor_path" 2>/dev/null || true)"
    commit="$(printf '%s\n' "$buildinfo" | awk '$1=="build" && $2 ~ /^vcs\.revision=/ {sub(/^vcs\.revision=/,"",$2); print $2; exit}')"
    if [ -z "$commit" ]; then
      commit="$(printf '%s\n' "$buildinfo" | sed -n 's/.*cmd\.CommitID=\([0-9a-f]\{40\}\).*/\1/p' | head -n1)"
    fi
  fi
  if [[ ! "$commit" =~ ^[0-9a-f]{40}$ ]]; then
    fail "unable to resolve exact 40-hex server commit for $OPENSTOR_BIN (set E2E_SERVER_COMMIT or provide embedded build info)"
  fi
  printf '%s' "$commit"
}

resolve_runner() {
  local label=$1 value=$2
  if [[ "$value" == */* ]]; then
    [ -x "$value" ] || fail "missing required $label executable: $value"
    printf '%s' "$value"
    return
  fi
  local resolved
  resolved="$(command -v "$value" 2>/dev/null || true)"
  [ -n "$resolved" ] || fail "missing required $label executable on PATH: $value"
  printf '%s' "$resolved"
}

run_go_v2_topology() {
  E2E_CLIENT_ENDPOINT="$ENDPOINT" \
  E2E_CLIENT_ACCESS_KEY="$ROOT_USER" \
  E2E_CLIENT_SECRET_KEY="$ROOT_PASSWORD" \
  E2E_CLIENT_REGION="us-east-1" \
  E2E_CLIENT_TOPOLOGY="distributed" \
  E2E_CLIENT_SUITE="topology" \
  E2E_CLIENT_PREFIX="e2e-distributed-go-v2" \
  E2E_CLIENT_RESULTS="$REPORT_DIR/go-v2-topology.json" \
  E2E_CLIENT_CACERT="$CERT_DIR/public.crt" \
  E2E_SERVER_COMMIT="$SERVER_COMMIT" \
  E2E_DRIVER_BIN="$DRIVER_BIN" \
  E2E_ROOT_USER="$ROOT_USER" \
  E2E_ROOT_PASSWORD="$ROOT_PASSWORD" \
  E2E_ADMIN_ENDPOINT="https://$CERT_HOST:9101" \
    "$GO_V2_RUNNER" > "$REPORT_DIR/go-v2-topology.log" 2>&1 \
    || fail "AWS Go v2 distributed topology assertion failed"
  [ -f "$REPORT_DIR/go-v2-topology.json" ] || fail "AWS Go v2 topology runner wrote no result JSON"
}

run_driver() {
  local command=$1
  shift
  E2E_CACERT="$CERT_DIR/public.crt" \
  E2E_ROOT_USER="$ROOT_USER" \
  E2E_ROOT_PASSWORD="$ROOT_PASSWORD" \
  E2E_ADMIN_ENDPOINT="https://$CERT_HOST:9101" \
  E2E_WEBHOOK_URL="http://$WEBHOOK_ADDR/hook" \
  E2E_WEBHOOK_TOKEN="$WEBHOOK_TOKEN" \
  E2E_COVERAGE_FILE="$REPORT_DIR/coverage.json" \
    "$DRIVER_BIN" "$command" "$ENDPOINT" "$@"
}

run_mint() {
  [ -n "$MINT_HARNESSES" ] || {
    log "Mint harnesses disabled by E2E_MINT_HARNESSES"
    return 0
  }
  [ -f "$MINT_ROOT_DIR/mint.sh" ] || fail "Mint runner not found at $MINT_ROOT_DIR"
  mkdir -p "$REPORT_DIR/mint-log"
  local harnesses=()
  read -r -a harnesses <<< "$MINT_HARNESSES"
  log "running Mint harnesses: ${harnesses[*]}"
  (
    cd "$MINT_ROOT_DIR"
    export MINT_ROOT_DIR
    export MINT_DATA_DIR="$MINT_ROOT_DIR/data"
    export MINT_MODE=core
    export MINT_LOG_DIR="$REPORT_DIR/mint-log"
    export SERVER_ENDPOINT="$CERT_HOST:9001"
    export SERVER_REGION=us-east-1
    export ENABLE_HTTPS=1
    export ENABLE_VIRTUAL_STYLE=0
    export ACCESS_KEY="$ROOT_USER"
    export SECRET_KEY="$ROOT_PASSWORD"
    ./mint.sh "${harnesses[@]}"
  ) > "$REPORT_DIR/mint.out" 2>&1
  if grep -q '"status":"FAIL"' "$REPORT_DIR/mint-log/log.json"; then
    fail "Mint harness reported a FAIL status"
  fi
}

main() {
  log "starting four-node OpenStor E2E in $WORK_DIR"
  GO_V2_RUNNER="$(resolve_runner 'AWS Go v2 runner' "$GO_V2_RUNNER")"
  SERVER_COMMIT="$(resolve_server_commit)"
  prepare_workdir
  if [ -d /opt/openstor-e2e/buildinfo ]; then
    cp /opt/openstor-e2e/buildinfo/*.buildinfo "$REPORT_DIR/"
  fi
  if [ -d /opt/openstor-e2e/licenses ]; then
    cp /opt/openstor-e2e/licenses/* "$REPORT_DIR/"
  fi
  if [ -f /opt/openstor-e2e/topology.json ]; then
    cp /opt/openstor-e2e/topology.json "$REPORT_DIR/"
  fi
  "$OPENSTOR_BIN" --version > "$REPORT_DIR/openstor.version" 2>/dev/null || true
  if command -v go >/dev/null 2>&1; then
    go version -m "$OPENSTOR_BIN" > "$REPORT_DIR/openstor.buildinfo" 2>&1 || true
  fi
  "$GO_V2_RUNNER" --version > "$REPORT_DIR/go-v2.version" 2>&1 || fail "AWS Go v2 runner did not report version"

  start_webhook
  setup_tls
  setup_loop_devices

  log "starting four-node distributed Erasure cluster with TLS and Webhook target"
  start_cluster
  wait_cluster_ready
  run_driver wait | tee "$REPORT_DIR/wait.log"

  log "running complete S3 route coverage driver"
  run_driver run > "$REPORT_DIR/s3-operations.log" 2>&1

  log "running AWS Go v2 distributed explicit 501 topology assertions"
  run_go_v2_topology

  rolling_restart_cluster
  wait_cluster_ready
  run_driver wait > "$REPORT_DIR/wait-after-restart.log" 2>&1
  run_driver verify > "$REPORT_DIR/post-restart-verify.log" 2>&1

  run_mint

  cat > "$REPORT_DIR/summary.txt" <<SUMMARY
result=passed
topology=4-node-4-loop-device
server_commit=$SERVER_COMMIT
nodes=4
drives=4
s3_api_coverage=all-registered-routes-and-rejected-subresources
rolling_restart=passed
post_restart_verify=passed
go_v2_topology=passed
go_v2_version=$(cat "$REPORT_DIR/go-v2.version")
mint_harnesses=$MINT_HARNESSES
SUMMARY
  chmod -R a+rX "$REPORT_DIR"
  log "four-node S3 E2E passed"
  log "artifacts written under $REPORT_DIR"
  cleanup
  trap - EXIT
}

main "$@"
