#!/usr/bin/env bash
# Reproducible local E2E matrix: FS and local single-pool success paths,
# explicit local multi-pool 501 paths, restart persistence, non-root IAM,
# and the three pinned current AWS SDK clients.
#
# Required binaries/runners are never skipped. Missing infrastructure is a
# hard failure. Evidence is written as machine-readable JSON under REPORT_DIR.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
OPENSTOR_BIN="${OPENSTOR_BIN:-openstor}"
DRIVER_BIN="${E2E_DRIVER_BIN:-openstor-e2e-driver}"

GO_V2_RUNNER="${E2E_GO_V2_RUNNER:-openstor-e2e-aws-go-v2}"
JS_V3_RUNNER="${E2E_JS_V3_RUNNER:-openstor-e2e-aws-js-v3}"
BOTO3_RUNNER="${E2E_BOTO3_RUNNER:-openstor-e2e-boto3}"

if [ -n "${E2E_WORK_DIR:-}" ]; then
  WORK_DIR="$E2E_WORK_DIR"
else
  WORK_DIR="/tmp/openstor-local-matrix"
fi
mkdir -p "$WORK_DIR"
WORK_DIR="$(cd "$WORK_DIR" && pwd)"
REPORT_DIR="${E2E_REPORT_DIR:-$WORK_DIR/artifacts}"
DATA_DIR="$WORK_DIR/data"
LOG_DIR="$WORK_DIR/logs"
HOME_DIR="$WORK_DIR/homes"
PID_DIR="$WORK_DIR/pids"
CERT_DIR="$WORK_DIR/certs"
SERVER_COMMIT="${E2E_SERVER_COMMIT:-$(git -C "$ROOT" rev-parse HEAD 2>/dev/null || echo unknown)}"

ROOT_USER="${E2E_ROOT_USER:-rootuser}"
ROOT_PASSWORD="${E2E_ROOT_PASSWORD:-rootpassword123}"
SERVER_REGION="us-east-1"
FS_PORT="${E2E_FS_PORT:-19300}"
POOL_PORT="${E2E_POOL_PORT:-19301}"
MULTIPOOL_PORT="${E2E_MULTI_POOL_PORT:-19302}"
MANIFEST="$ROOT/test/e2e/scenario-manifest.json"

PIDS=()
SERVER_PIDS=()

log() { printf '[local-matrix] %s\n' "$*"; }
fail() { printf '[local-matrix] ERROR: %s\n' "$*" >&2; exit 1; }

cleanup() {
  local rc=$?
  set +e
  for pid in "${SERVER_PIDS[@]:-}"; do
    [ -n "$pid" ] && kill "$pid" 2>/dev/null
  done
  for pid in "${SERVER_PIDS[@]:-}"; do
    [ -n "$pid" ] && wait "$pid" 2>/dev/null
  done
  if [ "$rc" -ne 0 ] && [ -d "$LOG_DIR" ]; then
    for f in "$LOG_DIR"/*; do
      [ -f "$f" ] || continue
      echo "=== $(basename "$f") ===" >&2
      tail -n 80 "$f" >&2
    done
  fi
}
trap cleanup EXIT

resolve_executable() {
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

require_file() {
  [ -f "$1" ] || fail "missing required file: $1"
}

require_file "$MANIFEST"
OPENSTOR_BIN="$(resolve_executable openstor "$OPENSTOR_BIN")"
DRIVER_BIN="$(resolve_executable e2e-driver "$DRIVER_BIN")"
GO_V2_RUNNER="$(resolve_executable 'AWS SDK Go v2 client runner' "$GO_V2_RUNNER")"
JS_V3_RUNNER="$(resolve_executable 'AWS SDK JavaScript v3 client runner' "$JS_V3_RUNNER")"
BOTO3_RUNNER="$(resolve_executable 'boto3/botocore client runner' "$BOTO3_RUNNER")"

mkdir -p "$REPORT_DIR/results" "$LOG_DIR" "$PID_DIR" "$HOME_DIR" "$CERT_DIR/CAs"
rm -rf "$DATA_DIR"
mkdir -p "$DATA_DIR"

"$OPENSTOR_BIN" --version > "$REPORT_DIR/openstor.version" 2>&1 || true
"$GO_V2_RUNNER" --version > "$REPORT_DIR/go-v2.version" 2>&1 || fail "AWS Go v2 runner did not report its pinned version"
"$JS_V3_RUNNER" --version > "$REPORT_DIR/js-v3.version" 2>&1 || fail "AWS JavaScript v3 runner did not report its pinned version"
"$BOTO3_RUNNER" --version > "$REPORT_DIR/boto3.version" 2>&1 || fail "boto3 runner did not report its pinned version"


setup_tls() {
  openssl req -x509 -newkey rsa:2048 -nodes \
    -keyout "$CERT_DIR/private.key" -out "$CERT_DIR/public.crt" \
    -days 2 -subj "/CN=127.0.0.1" \
    -addext "subjectAltName=IP:127.0.0.1" >/dev/null 2>&1
  cp "$CERT_DIR/public.crt" "$CERT_DIR/CAs/public.crt"
  chmod 0644 "$CERT_DIR/public.crt" "$CERT_DIR/CAs/public.crt"
  chmod 0600 "$CERT_DIR/private.key"
}

setup_tls

start_server() {
  local name=$1 port=$2
  shift 2
  local home="$HOME_DIR/$name"
  mkdir -p "$home"
  HOME="$home" \
  OPENSTOR_ROOT_USER="$ROOT_USER" \
  OPENSTOR_ROOT_PASSWORD="$ROOT_PASSWORD" \
    "$OPENSTOR_BIN" server --quiet --certs-dir "$CERT_DIR" --address "127.0.0.1:$port" "$@" \
    > "$LOG_DIR/openstor-$name.log" 2>&1 &
  local pid=$!
  SERVER_PIDS+=("$pid")
  echo "$pid" > "$PID_DIR/$name.pid"
  curl -fsS --cacert "$CERT_DIR/public.crt" --retry 120 --retry-connrefused --retry-delay 1 \
    "https://127.0.0.1:$port/openstor/health/ready" >/dev/null \
    || fail "$name server did not become ready"
}

stop_server() {
  local name=$1
  local file="$PID_DIR/$name.pid"
  [ -f "$file" ] || return 0
  local pid
  pid="$(cat "$file")"
  if kill -0 "$pid" 2>/dev/null; then
    kill "$pid" 2>/dev/null || true
    tail --pid="$pid" -f /dev/null 2>/dev/null || true
  fi
  rm -f "$file"
}

run_client() {
  local client=$1 runner=$2 topology=$3 suite=$4 endpoint=$5 result_name=$6
  local result="$REPORT_DIR/results/$result_name.json"
  local prefix="${7:-e2e-$topology-$client-$suite}"
  local iam_user="e2e-modern-$topology"
  local iam_secret="e2e-modern-secret-$topology"
  log "running $client suite=$suite topology=$topology -> $result_name"
  E2E_CLIENT_ENDPOINT="$endpoint" \
  E2E_CLIENT_ACCESS_KEY="$ROOT_USER" \
  E2E_CLIENT_SECRET_KEY="$ROOT_PASSWORD" \
  E2E_CLIENT_REGION="$SERVER_REGION" \
  E2E_CLIENT_TOPOLOGY="$topology" \
  E2E_CLIENT_SUITE="$suite" \
  E2E_CLIENT_PREFIX="$prefix" \
  E2E_CLIENT_RESULTS="$result" \
  E2E_CLIENT_CACERT="$CERT_DIR/public.crt" \
  E2E_SERVER_COMMIT="$SERVER_COMMIT" \
  E2E_DRIVER_BIN="$DRIVER_BIN" \
  E2E_ROOT_USER="$ROOT_USER" \
  E2E_ROOT_PASSWORD="$ROOT_PASSWORD" \
  E2E_IAM_USER="$iam_user" \
  E2E_IAM_SECRET="$iam_secret" \
    "$runner" | tee "$LOG_DIR/$result_name.log"
  [ -f "$result" ] || fail "$client suite=$suite did not write result JSON $result"
}

run_topology() {
  local topology=$1 port=$2
  local endpoint="https://127.0.0.1:$port"
  local name="openstor-$topology"

  if [ "$topology" = "fs" ]; then
    mkdir -p "$DATA_DIR/fs"
    start_server "$name" "$port" "$DATA_DIR/fs"
  else
    mkdir -p "$DATA_DIR/pool/d1" "$DATA_DIR/pool/d2" "$DATA_DIR/pool/d3" "$DATA_DIR/pool/d4"
    start_server "$name" "$port" \
      "$DATA_DIR/pool/d1" "$DATA_DIR/pool/d2" "$DATA_DIR/pool/d3" "$DATA_DIR/pool/d4"
  fi

  run_client go-v2 "$GO_V2_RUNNER" "$topology" full "$endpoint" "go-v2-$topology-full"
  run_client go-v2 "$GO_V2_RUNNER" "$topology" restart-prepare "$endpoint" "go-v2-$topology-restart-prepare" "e2e-$topology-go-v2-restart"
  stop_server "$name"
  if [ "$topology" = "fs" ]; then
    mkdir -p "$DATA_DIR/fs"
    start_server "$name" "$port" "$DATA_DIR/fs"
  else
    mkdir -p "$DATA_DIR/pool/d1" "$DATA_DIR/pool/d2" "$DATA_DIR/pool/d3" "$DATA_DIR/pool/d4"
    start_server "$name" "$port" \
      "$DATA_DIR/pool/d1" "$DATA_DIR/pool/d2" "$DATA_DIR/pool/d3" "$DATA_DIR/pool/d4"
  fi
  run_client go-v2 "$GO_V2_RUNNER" "$topology" restart-verify "$endpoint" "go-v2-$topology-restart-verify" "e2e-$topology-go-v2-restart"

  run_client js-v3 "$JS_V3_RUNNER" "$topology" full "$endpoint" "js-v3-$topology-full"
  run_client boto3 "$BOTO3_RUNNER" "$topology" full "$endpoint" "boto3-$topology-full"
  stop_server "$name"
}

run_multipool() {
  local endpoint="https://127.0.0.1:$MULTIPOOL_PORT"
  log "starting local two-pool Erasure topology"
  mkdir -p "$DATA_DIR/multipool/p1"/d{1..4} "$DATA_DIR/multipool/p2"/d{1..4}
  # Two independent four-drive pools in one process are encoded as two
  # endpoint pool arguments using the server's supported ellipses syntax.
  start_server "openstor-multipool" "$MULTIPOOL_PORT" \
    "$DATA_DIR/multipool/p1/d{1...4}" "$DATA_DIR/multipool/p2/d{1...4}"
  run_client go-v2 "$GO_V2_RUNNER" multi-pool topology "$endpoint" "go-v2-multipool-topology"
  stop_server "openstor-multipool"
}

run_topology fs "$FS_PORT"
run_topology single-pool "$POOL_PORT"
run_multipool

python3 - "$MANIFEST" "$REPORT_DIR" <<'PY'
import glob
import json
import pathlib
import sys

manifest = json.loads(pathlib.Path(sys.argv[1]).read_text())
report_dir = pathlib.Path(sys.argv[2])
results_dir = report_dir / "results"
runs = []
for path in sorted(results_dir.glob("*.json")):
    data = json.loads(path.read_text())
    data["_path"] = str(path)
    runs.append(data)

errors = []
required_runner_fields = ("client", "clientVersion", "serverCommit", "endpoint", "topology", "scenarios")
for run in runs:
    for field in required_runner_fields:
        if not run.get(field):
            errors.append(f"{run.get('_path')}: missing field {field}")
    if run.get("endpoint", "").startswith("https://") is False:
        pass
    for scenario in run.get("scenarios", []):
        if scenario.get("status") != "passed":
            errors.append(f"{run.get('_path')}: scenario {scenario.get('name')} status={scenario.get('status')} error={scenario.get('error', '')}")

def passed_scenarios(topology):
    passed = {}
    for run in runs:
        if run.get("topology") != topology:
            continue
        for scenario in run.get("scenarios", []):
            if scenario.get("status") == "passed":
                passed.setdefault(scenario["name"], []).append((run, scenario))
    return passed

for client_name, spec in manifest["clients"].items():
    for topology in manifest["topologies"]:
        passed = passed_scenarios(topology)
        expected = list(spec["requiredScenarios"])
        if topology == "single-pool":
            expected += spec.get("singlePoolOnlyScenarios", [])
        client_names = {run.get("client") for run, _ in sum(passed.values(), []) if run.get("topology") == topology}
        if client_name not in client_names:
            errors.append(f"missing client result: {client_name} topology={topology}")
        for scenario_name in expected:
            matches = [
                (run, scenario)
                for run, scenario in passed.get(scenario_name, [])
                if run.get("client") == client_name
            ]
            if not matches:
                errors.append(f"missing passed scenario: client={client_name} topology={topology} scenario={scenario_name}")

all_tags = set()
for run in runs:
    if run.get("topology") == "multi-pool":
        continue
    for scenario in run.get("scenarios", []):
        if scenario.get("status") == "passed":
            for tag in scenario.get("tags", []):
                all_tags.add(tag)
for required in manifest["globalCoverage"]:
    if required.startswith("topology-"):
        continue
    if required not in all_tags:
        errors.append(f"missing required coverage tag: {required}")

if not any(run.get("topology") == "multi-pool" and any(s.get("name") == "topology-multipool-501" and s.get("status") == "passed" for s in run.get("scenarios", [])) for run in runs):
    errors.append("missing passed multi-pool explicit 501/not-implemented scenario")

if errors:
    for err in errors:
        print(f"[local-matrix] COVERAGE ERROR: {err}", file=sys.stderr)
    sys.exit(1)

summary = {
    "schema": 1,
    "result": "passed",
    "topologies": ["fs", "single-pool", "multi-pool"],
    "serverCommit": runs[0].get("serverCommit") if runs else "unknown",
    "serverVersion": (report_dir / "openstor.version").read_text().strip(),
    "clientVersions": {
        "go-v2": (report_dir / "go-v2.version").read_text().strip(),
        "js-v3": (report_dir / "js-v3.version").read_text().strip(),
        "boto3": (report_dir / "boto3.version").read_text().strip(),
    },
    "runs": [
        {
            "client": run.get("client"),
            "clientVersion": run.get("clientVersion"),
            "serverCommit": run.get("serverCommit"),
            "topology": run.get("topology"),
            "endpoint": run.get("endpoint"),
            "scenarios": [
                {"name": s.get("name"), "status": s.get("status"), "tags": s.get("tags", [])}
                for s in run.get("scenarios", [])
            ],
        }
        for run in runs
    ],
}
(report_dir / "matrix-summary.json").write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n")
print(f"[local-matrix] PASSED {len(runs)} runs with {len(all_tags)} coverage tags")
PY

chmod -R a+rX "$REPORT_DIR"
log "matrix passed; summary: $REPORT_DIR/matrix-summary.json"
cleanup
trap - EXIT
