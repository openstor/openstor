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
ROOT_USER="${E2E_ROOT_USER:-rootuser}"
ROOT_PASSWORD="${E2E_ROOT_PASSWORD:-rootpassword123}"
SOURCE_PORT="${E2E_REPLICATION_SOURCE_PORT:-19400}"
TARGET_PORT="${E2E_REPLICATION_TARGET_PORT:-19401}"
PROXY_PORT="${E2E_REPLICATION_PROXY_PORT:-19450}"
SOURCE_CONSOLE_PORT="${E2E_REPLICATION_SOURCE_CONSOLE_PORT:-19500}"
TARGET_CONSOLE_PORT="${E2E_REPLICATION_TARGET_CONSOLE_PORT:-19501}"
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

resolve_server_commit() {
  local openstor_path="$OPENSTOR_BIN" explicit="${E2E_SERVER_COMMIT:-}" commit=""
  if [[ "$openstor_path" != */* ]]; then
    openstor_path="$(command -v "$openstor_path" 2>/dev/null || true)"
  fi
  if [ -n "$explicit" ]; then
    commit="$explicit"
  elif [ -f /opt/openstor-e2e/buildinfo/server-commit ]; then
    commit="$(tr -d '[:space:]' < /opt/openstor-e2e/buildinfo/server-commit)"
  elif [ -f "$ROOT/buildinfo/server-commit" ]; then
    commit="$(tr -d '[:space:]' < "$ROOT/buildinfo/server-commit")"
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
SERVER_COMMIT="$(resolve_server_commit)"

rm -rf "$REPORT_DIR" "$LOG_DIR" "$CERT_DIR" "$PID_DIR" "$HOME_DIR" "$DATA_DIR"
mkdir -p "$REPORT_DIR/results" "$LOG_DIR" "$CERT_DIR/CAs" "$PID_DIR" "$HOME_DIR"
mkdir -p "$DATA_DIR/source"/d{1..4} "$DATA_DIR/target"/d{1..4}

openssl req -x509 -newkey rsa:2048 -nodes -keyout "$CERT_DIR/private.key" -out "$CERT_DIR/public.crt" \
  -days 2 -subj "/CN=127.0.0.1" -addext "subjectAltName=IP:127.0.0.1" >/dev/null 2>&1
cp "$CERT_DIR/public.crt" "$CERT_DIR/CAs/public.crt"
chmod 0644 "$CERT_DIR/public.crt" "$CERT_DIR/CAs/public.crt"
chmod 0600 "$CERT_DIR/private.key"

"$OPENSTOR_BIN" --version > "$REPORT_DIR/openstor.version" 2>&1 || true
if [ -f /opt/openstor-e2e/buildinfo/openstor.buildinfo ]; then
  cp /opt/openstor-e2e/buildinfo/openstor.buildinfo "$REPORT_DIR/openstor.buildinfo"
elif command -v go >/dev/null 2>&1; then
  go version -m "$OPENSTOR_BIN" > "$REPORT_DIR/openstor.buildinfo" 2>&1 || true
fi
"$GO_V2_RUNNER" --version > "$REPORT_DIR/go-v2.version" 2>&1 || fail "AWS Go v2 runner did not report version"
"$PYTHON_BIN" --version > "$REPORT_DIR/python-for-proxy.version" 2>&1

start_server() {
  local name=$1 port=$2 dir=$3 console_port=$4
  local home="$HOME_DIR/$name"
  mkdir -p "$home"
  HOME="$home" OPENSTOR_ROOT_USER="$ROOT_USER" OPENSTOR_ROOT_PASSWORD="$ROOT_PASSWORD" \
    "$OPENSTOR_BIN" server --quiet --certs-dir "$CERT_DIR" --address "127.0.0.1:$port" --console-address "127.0.0.1:$console_port" \
      "$dir/d1" "$dir/d2" "$dir/d3" "$dir/d4" > "$LOG_DIR/$name.log" 2>&1 &
  local pid=$!
  PIDS+=("$pid")
  echo "$pid" > "$PID_DIR/$name.pid"
  curl -fsS --cacert "$CERT_DIR/public.crt" --retry 120 --retry-connrefused --retry-delay 1 \
    "https://127.0.0.1:$port/openstor/health/ready" >/dev/null 2>&1 \
    || fail "$name server did not become ready"
}

start_server source "$SOURCE_PORT" "$DATA_DIR/source" "$SOURCE_CONSOLE_PORT"
start_server target "$TARGET_PORT" "$DATA_DIR/target" "$TARGET_CONSOLE_PORT"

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
  E2E_ADMIN_SOURCE_ENDPOINT="https://127.0.0.1:$SOURCE_CONSOLE_PORT" \
  E2E_ADMIN_TARGET_ENDPOINT="https://127.0.0.1:$TARGET_CONSOLE_PORT" \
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
  E2E_DRIVER_BIN="$DRIVER_BIN" \
  E2E_ADMIN_SOURCE_ENDPOINT="https://127.0.0.1:$SOURCE_CONSOLE_PORT" \
  E2E_ADMIN_TARGET_ENDPOINT="https://127.0.0.1:$TARGET_CONSOLE_PORT" \
  E2E_REPLICATION_SOURCE_ENDPOINT="$SOURCE_ENDPOINT" \
  E2E_REPLICATION_SOURCE_BUCKET="$SOURCE_BUCKET" \
  E2E_REPLICATION_TARGET_BUCKET="$TARGET_BUCKET" \
  E2E_REPLICATION_FAULT_LOG="$PROXY_LOG" \
  E2E_REPLICATION_CONTROL_FILE="$CONTROL_FILE" \
  E2E_REPLICATION_SOURCE_DISK_DIRS="$DATA_DIR/source/d1,$DATA_DIR/source/d2,$DATA_DIR/source/d3,$DATA_DIR/source/d4" \
  E2E_REPLICATION_LARGE_UPLOAD_ID="${E2E_REPLICATION_LARGE_UPLOAD_ID:-}" \
  E2E_REPLICATION_EXPECTED_SOURCE_ETAG="${EXPECTED_SOURCE_ETAG:-}" \
  E2E_REPLICATION_EXPECTED_SOURCE_VERSION_ID="${EXPECTED_SOURCE_VERSION_ID:-}" \
    "$GO_V2_RUNNER" | tee "$LOG_DIR/$result_name.log"
  [ -f "$result" ] || fail "suite $suite did not write $result"
}

# Arm one mid-transfer fault before the large multipart replication begins.
printf 'threshold=131072\n' > "$CONTROL_FILE"
run_repl replication-source-large "$SOURCE_ENDPOINT" repl-source-large
mapfile -t SOURCE_LARGE_FIELDS < <("$PYTHON_BIN" - "$REPORT_DIR/results/repl-source-large.json" <<'PY'
import json, sys
data = json.load(open(sys.argv[1], encoding="utf-8"))
details = data["scenarios"][0].get("details", {})
print(details.get("uploadId", ""))
print(details.get("sourceETag", ""))
print(details.get("sourceVersionId", ""))
PY
)
E2E_REPLICATION_LARGE_UPLOAD_ID="${SOURCE_LARGE_FIELDS[0]:-}"
EXPECTED_SOURCE_ETAG="${SOURCE_LARGE_FIELDS[1]:-}"
EXPECTED_SOURCE_VERSION_ID="${SOURCE_LARGE_FIELDS[2]:-}"
[ -n "$E2E_REPLICATION_LARGE_UPLOAD_ID" ] || fail "did not extract source multipart upload id"
[ -n "$EXPECTED_SOURCE_ETAG" ] || fail "did not extract pre-replication source ETag"
[ -n "$EXPECTED_SOURCE_VERSION_ID" ] || fail "did not extract pre-replication source VersionId"

run_repl replication-target-large "$TARGET_ENDPOINT" repl-target-large
run_repl replication-source-event "$SOURCE_ENDPOINT" repl-source-event
run_repl replication-target-event-release "$TARGET_ENDPOINT" repl-target-event-release
run_repl replication-source-ssec "$SOURCE_ENDPOINT" repl-source-ssec
run_repl replication-target-ssec "$TARGET_ENDPOINT" repl-target-ssec

"$PYTHON_BIN" - "$REPORT_DIR" "$PROXY_LOG" "$SERVER_COMMIT" <<'PY'
import datetime
import json
import pathlib
import sys

report_dir = pathlib.Path(sys.argv[1])
proxy_log = pathlib.Path(sys.argv[2])
expected_commit = sys.argv[3]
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
version_path = report_dir / "go-v2.version"
expected_version = version_path.read_text().strip() if version_path.is_file() else ""
if not expected_version:
    errors.append(f"missing pinned go-v2 version file {version_path}")
for name, scenario in expected.items():
    path = report_dir / "results" / f"{name}.json"
    if not path.is_file():
        errors.append(f"missing result {path}")
        continue
    data = json.loads(path.read_text())
    runs.append(data)
    if data.get("clientVersion") != expected_version:
        errors.append(f"{name}: clientVersion {data.get('clientVersion')!r} != pinned {expected_version!r}")
    commit = data.get("serverCommit")
    if not commit or commit == "unknown":
        errors.append(f"{name}: missing or unknown serverCommit {commit!r}")
    elif commit != expected_commit:
        errors.append(f"{name}: serverCommit {commit!r} != expected {expected_commit!r}")
    match = [s for s in data.get("scenarios", []) if s.get("name") == scenario]
    if not match or match[0].get("status") != "passed":
        errors.append(f"{name}: scenario {scenario} not passed")
for data in runs:
    for scenario in data.get("scenarios", []):
        if scenario.get("status") != "passed":
            errors.append(f"{data.get('suite')}: scenario {scenario.get('name')} failed: {scenario.get('error')}")
large = report_dir / "results" / "repl-source-large.json"
target_large = report_dir / "results" / "repl-target-large.json"
if large.is_file():
    details = json.loads(large.read_text())["scenarios"][0].get("details", {})
    if details.get("partStateBytes", 0) <= 8192:
        errors.append(f"measured source part state metadata is not >8KiB: {details.get('partStateBytes')}")
    if details.get("partStateSource") != "source-xl-meta":
        errors.append(f"source partStateBytes was not measured from persisted xl.meta: {details.get('partStateSource')!r}")
    if details.get("partStateMetadataDisks", 0) < 1:
        errors.append("source part state metadata disk count is empty")
    if target_large.is_file():
        target_details = json.loads(target_large.read_text())["scenarios"][0].get("details", {})
        for field in ("sourceETag", "targetETag"):
            if target_details.get(field) != details.get("sourceETag"):
                errors.append(f"pre-replication source ETag {details.get('sourceETag')!r} != post-replication {field} {target_details.get(field)!r}")
        for field in ("sourceVersionId", "targetVersionId"):
            if target_details.get(field) != details.get("sourceVersionId"):
                errors.append(f"pre-replication source VersionId {details.get('sourceVersionId')!r} != post-replication {field} {target_details.get(field)!r}")
target_event = report_dir / "results" / "repl-target-event-release.json"
if target_event.is_file():
    details = json.loads(target_event.read_text())["scenarios"][0].get("details", {})
    parse = lambda value: datetime.datetime.fromisoformat(value.replace("Z", "+00:00"))
    try:
        source_off = parse(details["sourceRetainUntil"])
        target_off = parse(details["targetOffRetainUntil"])
        target_on = parse(details["targetOnRetainUntil"])
    except Exception as exc:  # noqa: BLE001
        errors.append(f"event release details not parseable: {exc}")
    else:
        if target_off <= source_off:
            errors.append(f"target OFF retain-until {target_off.isoformat()} is not after source OFF retain-until {source_off.isoformat()}")
        if (target_off - source_off).total_seconds() < 1.5:
            errors.append(f"target OFF minus source OFF is only {(target_off - source_off).total_seconds()}s, not controlled delay evidence")
        if target_off <= target_on:
            errors.append(f"target OFF retain-until {target_off.isoformat()} is not after target ON retain-until {target_on.isoformat()}")
    if details.get("controlledDelayMs") != 3000:
        errors.append(f"event release controlledDelayMs must be exact 3000, got {details.get('controlledDelayMs')!r}")
    if details.get("delayLogObserved") is not True:
        errors.append("event release did not record observed proxy DELAY log")
    if details.get("targetOffRetainedOnReread") is not True:
        errors.append("event release idempotent reread was not recorded")
    if details.get("destinationTimeRelease") is not True:
        errors.append("event release did not record destination-time release")
proxy_text = proxy_log.read_text() if proxy_log.is_file() else ""
if "FAULT" not in proxy_text:
    errors.append("fault proxy did not inject a replication transfer fault")
delay_lines = [line for line in proxy_text.splitlines() if line.startswith("DELAY ms=")]
if not delay_lines:
    errors.append("fault proxy did not inject the controlled event-release delay")
elif len(delay_lines) != 1 or not delay_lines[0].startswith("DELAY ms=3000 bytes="):
    errors.append(f"event release DELAY log was not exactly one DELAY ms=3000 bytes=<n> record: {delay_lines!r}")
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
    "serverCommit": expected_commit,
    "serverVersion": (report_dir / "openstor.version").read_text().strip(),
    "clientVersions": {"go-v2": expected_version},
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
