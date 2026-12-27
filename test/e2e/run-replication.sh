#!/usr/bin/env bash
# Two-cluster local single-pool Erasure replication E2E.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
OPENSTOR_BIN="${OPENSTOR_BIN:-openstor}"
DRIVER_BIN="${E2E_DRIVER_BIN:-openstor-e2e-driver}"
GO_V2_RUNNER="${E2E_GO_V2_RUNNER:-openstor-e2e-aws-go-v2}"
PYTHON_BIN="${E2E_BOTO3_PYTHON:-python3}"
WORK_ROOT="${E2E_WORK_DIR:-/tmp/openstor-replication}"
REPORT_DIR="${E2E_REPORT_DIR:-$WORK_ROOT/artifacts}"
SERVER_COMMIT="${E2E_SERVER_COMMIT:-$(git -C "$ROOT" rev-parse HEAD 2>/dev/null || echo unknown)}"
ROOT_USER="${E2E_ROOT_USER:-rootuser}"
ROOT_PASSWORD="${E2E_ROOT_PASSWORD:-rootpassword123}"
SOURCE_PORT="${E2E_REPLICATION_SOURCE_PORT:-19400}"
TARGET_PORT="${E2E_REPLICATION_TARGET_PORT:-19401}"
PROXY_PORT="${E2E_REPLICATION_PROXY_PORT:-19450}"
SOURCE_BUCKET="e2e-repl-source"
TARGET_BUCKET="e2e-repl-target"

DATA_DIR="$WORK_ROOT/data"
LOG_DIR="$WORK_ROOT/logs"
CERT_DIR="$WORK_ROOT/certs"
PID_DIR="$WORK_ROOT/pids"
HOME_DIR="$WORK_ROOT/homes"
CONTROL_FILE="$WORK_ROOT/fault-control"
PROXY_LOG="$WORK_ROOT/fault-proxy.log"
PIDS=()

log() { printf '[replication] %s\n' "$*"; }
fail() { printf '[replication] ERROR: %s\n' "$*" >&2; exit 1; }

resolve() {
  local label=$1 value=$2 resolved
  if [[ "$value" == */* ]]; then
    [ -x "$value" ] || fail "missing required $label executable: $value"
    printf '%s' "$value"; return
  fi
  resolved="$(command -v "$value" 2>/dev/null || true)"
  [ -n "$resolved" ] || fail "missing required $label executable on PATH: $value"
  printf '%s' "$resolved"
}

cleanup() {
  local rc=$?
  set +e
  for pid in "${PIDS[@]:-}"; do [ -n "$pid" ] && kill "$pid" 2>/dev/null; done
  for pid in "${PIDS[@]:-}"; do [ -n "$pid" ] && wait "$pid" 2>/dev/null; done
  if [ "$rc" -ne 0 ] && [ -d "$LOG_DIR" ]; then
    for f in "$LOG_DIR"/* "$PROXY_LOG"; do
      [ -f "$f" ] || continue
      echo "=== $(basename "$f") ===" >&2
      tail -n 100 "$f" >&2
    done
  fi
}
trap cleanup EXIT

OPENSTOR_BIN="$(resolve openstor "$OPENSTOR_BIN")"
DRIVER_BIN="$(resolve e2e-driver "$DRIVER_BIN")"
GO_V2_RUNNER="$(resolve 'AWS SDK Go v2 runner' "$GO_V2_RUNNER")"
[ -x "$PYTHON_BIN" ] || PYTHON_BIN="$(resolve python "$PYTHON_BIN")"
[ -f "$ROOT/test/e2e/fault-proxy.py" ] || fail "missing fault proxy"

mkdir -p "$REPORT_DIR/results" "$LOG_DIR" "$CERT_DIR/CAs" "$PID_DIR" "$HOME_DIR"
rm -rf "$DATA_DIR"
mkdir -p "$DATA_DIR/source"/d{1..4} "$DATA_DIR/target"/d{1..4}

openssl req -x509 -newkey rsa:2048 -nodes -keyout "$CERT_DIR/private.key" -out "$CERT_DIR/public.crt" \
  -days 2 -subj "/CN=127.0.0.1" -addext "subjectAltName=IP:127.0.0.1" >/dev/null 2>&1
cp "$CERT_DIR/public.crt" "$CERT_DIR/CAs/public.crt"
chmod 0644 "$CERT_DIR/public.crt" "$CERT_DIR/CAs/public.crt"
chmod 0600 "$CERT_DIR/private.key"

"$OPENSTOR_BIN" --version > "$REPORT_DIR/openstor.version" 2>&1 || true
"$GO_V2_RUNNER" --version > "$REPORT_DIR/go-v2.version" 2>&1 || fail "AWS Go v2 runner did not report version"
"$PYTHON_BIN" --version > "$REPORT_DIR/python-for-proxy.version" 2>&1

start_server() {
  local name=$1 port=$2 dir=$3
  local home="$HOME_DIR/$name"
  mkdir -p "$home"
  HOME="$home" OPENSTOR_ROOT_USER="$ROOT_USER" OPENSTOR_ROOT_PASSWORD="$ROOT_PASSWORD" \
    "$OPENSTOR_BIN" server --quiet --certs-dir "$CERT_DIR" --address "127.0.0.1:$port" \
      "$dir/d1" "$dir/d2" "$dir/d3" "$dir/d4" > "$LOG_DIR/$name.log" 2>&1 &
  local pid=$!
  PIDS+=("$pid")
  echo "$pid" > "$PID_DIR/$name.pid"
  curl -fsS --cacert "$CERT_DIR/public.crt" --retry 120 --retry-connrefused --retry-delay 1 \
    "https://127.0.0.1:$port/openstor/health/ready" >/dev/null 2>&1 \
    || fail "$name server did not become ready"
}

start_server source "$SOURCE_PORT" "$DATA_DIR/source"
start_server target "$TARGET_PORT" "$DATA_DIR/target"

: > "$PROXY_LOG"
rm -f "$CONTROL_FILE"
"$PYTHON_BIN" "$ROOT/test/e2e/fault-proxy.py" 127.0.0.1 "$PROXY_PORT" 127.0.0.1 "$TARGET_PORT" "$CONTROL_FILE" "$PROXY_LOG" \
  > "$LOG_DIR/fault-proxy.log" 2>&1 &
PIDS+=("$!")
curl -fsS --cacert "$CERT_DIR/public.crt" --retry 60 --retry-connrefused --retry-delay 1 \
  "https://127.0.0.1:$PROXY_PORT/openstor/health/ready" >/dev/null 2>&1 \
  || fail "fault proxy did not forward target health"

SOURCE_ENDPOINT="https://127.0.0.1:$SOURCE_PORT"
TARGET_ENDPOINT="https://127.0.0.1:$TARGET_PORT"

E2E_CACERT="$CERT_DIR/public.crt" E2E_ROOT_USER="$ROOT_USER" E2E_ROOT_PASSWORD="$ROOT_PASSWORD" \
  "$DRIVER_BIN" replication-setup "$SOURCE_ENDPOINT" "$TARGET_ENDPOINT" "127.0.0.1:$PROXY_PORT" \
  "$SOURCE_BUCKET" "$TARGET_BUCKET" > "$REPORT_DIR/replication-setup.log" 2>&1 \
  || fail "replication setup failed"

run_repl() {
  local suite=$1 endpoint=$2 result_name=$3
  local result="$REPORT_DIR/results/$result_name.json"
  log "running go-v2 suite=$suite -> $result_name"
  E2E_CLIENT_ENDPOINT="$endpoint" \
  E2E_CLIENT_ACCESS_KEY="$ROOT_USER" \
  E2E_CLIENT_SECRET_KEY="$ROOT_PASSWORD" \
  E2E_CLIENT_REGION="us-east-1" \
  E2E_CLIENT_TOPOLOGY="single-pool" \
  E2E_CLIENT_SUITE="$suite" \
  E2E_CLIENT_PREFIX="repl-$suite" \
  E2E_CLIENT_RESULTS="$result" \
  E2E_CLIENT_CACERT="$CERT_DIR/public.crt" \
  E2E_SERVER_COMMIT="$SERVER_COMMIT" \
  E2E_REPLICATION_SOURCE_ENDPOINT="$SOURCE_ENDPOINT" \
  E2E_REPLICATION_SOURCE_BUCKET="$SOURCE_BUCKET" \
  E2E_REPLICATION_TARGET_BUCKET="$TARGET_BUCKET" \
  E2E_REPLICATION_FAULT_LOG="$PROXY_LOG" \
  E2E_REPLICATION_LARGE_UPLOAD_ID="${E2E_REPLICATION_LARGE_UPLOAD_ID:-}" \
    "$GO_V2_RUNNER" | tee "$LOG_DIR/$result_name.log"
  [ -f "$result" ] || fail "suite $suite did not write $result"
}

# Arm one mid-transfer fault before the large multipart replication begins.
printf 'threshold=131072\n' > "$CONTROL_FILE"
run_repl replication-source-large "$SOURCE_ENDPOINT" repl-source-large
E2E_REPLICATION_LARGE_UPLOAD_ID="$("$PYTHON_BIN" - "$REPORT_DIR/results/repl-source-large.json" <<'PY'
import json, sys
data = json.load(open(sys.argv[1], encoding="utf-8"))
print(data["scenarios"][0].get("details", {}).get("uploadId", ""))
PY
)"
[ -n "$E2E_REPLICATION_LARGE_UPLOAD_ID" ] || fail "did not extract source multipart upload id"

run_repl replication-target-large "$TARGET_ENDPOINT" repl-target-large
run_repl replication-source-event "$SOURCE_ENDPOINT" repl-source-event
run_repl replication-target-event-release "$TARGET_ENDPOINT" repl-target-event-release
run_repl replication-source-ssec "$SOURCE_ENDPOINT" repl-source-ssec
run_repl replication-target-ssec "$TARGET_ENDPOINT" repl-target-ssec

"$PYTHON_BIN" - "$REPORT_DIR" "$PROXY_LOG" <<'PY'
import glob, json, pathlib, sys
report_dir = pathlib.Path(sys.argv[1])
proxy_log = pathlib.Path(sys.argv[2])
runs = []
errors = []
expected = {
    "repl-source-large": "replication-source-large-multipart",
    "repl-target-large": "replication-target-large-stability-retry",
    "repl-source-event": "replication-source-event-hold",
    "repl-target-event-release": "replication-event-hold-release",
    "repl-source-ssec": "replication-source-ssec",
    "repl-target-ssec": "replication-ssec-excluded",
}
for name, scenario in expected.items():
    path = report_dir / "results" / f"{name}.json"
    if not path.is_file():
        errors.append(f"missing result {path}")
        continue
    data = json.loads(path.read_text())
    runs.append(data)
    match = [s for s in data.get("scenarios", []) if s.get("name") == scenario]
    if not match or match[0].get("status") != "passed":
        errors.append(f"{name}: scenario {scenario} not passed")
for data in runs:
    for scenario in data.get("scenarios", []):
        if scenario.get("status") != "passed":
            errors.append(f"{data.get('suite')}: scenario {scenario.get('name')} failed: {scenario.get('error')}")
large = report_dir / "results" / "repl-source-large.json"
if large.is_file():
    details = json.loads(large.read_text())["scenarios"][0].get("details", {})
    if details.get("partStateBytes", 0) <= 8192:
        errors.append(f"large multipart part state is not >8KiB: {details.get('partStateBytes')}")
proxy_text = proxy_log.read_text() if proxy_log.is_file() else ""
if "FAULT" not in proxy_text:
    errors.append("fault proxy did not inject a replication transfer fault")
tags = sorted({tag for run in runs for scenario in run.get("scenarios", []) if scenario.get("status") == "passed" for tag in scenario.get("tags", [])})
required_tags = [
    "replication-source-large-multipart",
    "replication-target-large",
    "replication-cancel-retry",
    "replication-source-event-hold",
    "replication-event-hold-release",
    "replication-source-ssec",
    "replication-ssec-excluded",
]
for tag in required_tags:
    if tag not in tags:
        errors.append(f"missing replication coverage tag {tag}")
if errors:
    for err in errors:
        print(f"[replication] COVERAGE ERROR: {err}", file=sys.stderr)
    sys.exit(1)
summary = {
    "schema": 1,
    "result": "passed",
    "topology": "two-cluster-single-pool-erasure",
    "sourceBucket": "e2e-repl-source",
    "targetBucket": "e2e-repl-target",
    "serverCommit": runs[0].get("serverCommit"),
    "serverVersion": (report_dir / "openstor.version").read_text().strip(),
    "clientVersions": {"go-v2": (report_dir / "go-v2.version").read_text().strip()},
    "faultLog": proxy_text.strip().splitlines(),
    "tags": tags,
    "runs": [
        {
            "suite": run.get("suite"),
            "client": run.get("client"),
            "clientVersion": run.get("clientVersion"),
            "topology": run.get("topology"),
            "endpoint": run.get("endpoint"),
            "scenarios": [
                {"name": s.get("name"), "status": s.get("status"), "tags": s.get("tags", []), "details": s.get("details", {})}
                for s in run.get("scenarios", [])
            ],
        }
        for run in runs
    ],
}
(report_dir / "replication-summary.json").write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n")
print(f"[replication] PASSED {len(runs)} suites")
PY

chmod -R a+rX "$REPORT_DIR"
log "replication passed; summary: $REPORT_DIR/replication-summary.json"
cleanup
trap - EXIT
