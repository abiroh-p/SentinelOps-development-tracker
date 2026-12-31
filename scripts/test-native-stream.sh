#!/usr/bin/env bash

set -euo pipefail
umask 077

cd "$(dirname "${BASH_SOURCE[0]}")/.."

DIR="$HOME/.local/share/sentinelops-containment"

: "${SENTINELOPS_NATIVE_DATABASE_URL:?Native database URL required}"

PORT=33270

KUBE=(
  kubectl
  --kubeconfig "$DIR/admin.kubeconfig"
  --context kind-sentinelops-containment
)

CLUSTER_UID="$(cat "$DIR/cluster.uid")"

EVIDENCE="$(mktemp -d "$DIR/native-stream-test.XXXXXX")"

MARKER="SENTINELOPS_LIVE_STREAM_$(date +%s%N)"
SHELL_MARKER="${MARKER}_SHELL"
SHELL_PROBE="${SENTINELOPS_LIVE_SHELL_PROBE:-false}"

case "$SHELL_PROBE" in
  true|false) ;;
  *)
    echo "FAIL: invalid shell probe configuration"
    exit 1
    ;;
esac

if [ "$SHELL_PROBE" = true ]; then
  echo "Shell marker: $SHELL_MARKER"
fi

FORWARD_PID=""
PROBE_PID=""

cleanup() {
  for pid in "$PROBE_PID" "$FORWARD_PID"; do
    if [ -n "$pid" ]; then
      kill "$pid" 2>/dev/null || true
      wait "$pid" 2>/dev/null || true
    fi
  done
}

trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

echo "Evidence: $EVIDENCE"

test "$CLUSTER_UID" = \
  "$("${KUBE[@]}" get namespace kube-system \
    -o jsonpath='{.metadata.uid}')"

echo "PASS: correct cluster"

for binary in \
  kubearmor-collector \
  normalize-runtime-event \
  ingest-native-event; do

  test -x "$DIR/$binary" || {
    echo "FAIL: missing executable $binary"
    exit 1
  }
done

if [ -n "$(ss -H -ltn "sport = :$PORT")" ]; then
  echo "FAIL: test port already in use"
  exit 1
fi

echo "=== START PORT-FORWARD ==="

"${KUBE[@]}" -n kubearmor port-forward \
  --address 127.0.0.1 \
  deployment/kubearmor-relay \
  "$PORT:32767" \
  > "$EVIDENCE/port-forward.log" 2>&1 &

FORWARD_PID=$!

READY=false

for i in $(seq 1 20); do
  kill -0 "$FORWARD_PID"

  if grep -q "Forwarding from" \
    "$EVIDENCE/port-forward.log"; then

    READY=true
    break
  fi

  sleep 1
done

test "$READY" = true

echo "PASS: relay connection ready"

echo "=== GENERATE RUNTIME ACTIVITY ==="

(
  sleep 3

  for i in $(seq 1 3); do
    timeout 8s "${KUBE[@]}" -n runtime-test \
      exec runtime-probe -- \
      /bin/echo "$MARKER"

    timeout 8s "${KUBE[@]}" -n runtime-test \
      exec runtime-probe -- \
      /bin/cat /etc/hostname

    if [ "$SHELL_PROBE" = true ]; then
      timeout 8s "${KUBE[@]}" -n runtime-test \
        exec runtime-probe -- \
        /bin/sh -c 'printf "%s\n" "$1"' sentinelops "$SHELL_MARKER"
    fi

    sleep 2
  done
) > "$EVIDENCE/probe.log" 2>&1 &

PROBE_PID=$!

echo "=== LIVE INGESTION ==="
echo "Collecting for 35 seconds..."

if timeout \
  --preserve-status \
  --signal=TERM \
  --kill-after=5s \
  35s \
  "$DIR/kubearmor-collector" \
    --address "127.0.0.1:$PORT" \
    --cluster-id sentinelops-containment \
    --cluster-uid "$CLUSTER_UID" \
    --namespace runtime-test \
    --pod runtime-probe \
    --allow-insecure-local-lab \
    2> "$EVIDENCE/collector.log" |
  tee "$EVIDENCE/native-events.jsonl" |
  "$DIR/ingest-native-event" \
    --allow-local-lab \
    --stream \
    --kubeconfig "$DIR/telemetry-reader.kubeconfig" \
    --context sentinelops-telemetry-reader \
    --cluster-id sentinelops-containment \
    --cluster-uid "$CLUSTER_UID" \
    --namespace runtime-test \
    --pod runtime-probe \
    > "$EVIDENCE/receipts.jsonl" \
    2> "$EVIDENCE/ingestion.log"; then

  echo "PASS: live ingestion stream completed"

else
  echo "FAIL: ingestion pipeline failed"

  tail -n 20 "$EVIDENCE/collector.log"
  tail -n 20 "$EVIDENCE/ingestion.log"

  exit 1
fi

wait "$PROBE_PID"
PROBE_PID=""

echo "=== VERIFY STREAM SUMMARY ==="

jq -Rsce '
  [
    split("\n")[] |
    fromjson? |
    select(.phase == "stream_summary")
  ] | last // error("missing stream summary")
' "$EVIDENCE/ingestion.log" \
  > "$EVIDENCE/summary.json"

cat "$EVIDENCE/summary.json" | jq .

jq -e '
  .received > 0
  and .created > 0
  and .failed == 0
  and .receipt_errors == 0
  and .received == (.created + .duplicates)
' "$EVIDENCE/summary.json" >/dev/null

echo "PASS: stream processing statistics verified"

EXPECTED_RECEIPTS="$(jq -er '.received' \
  "$EVIDENCE/summary.json")"

jq -s -e --argjson expected "$EXPECTED_RECEIPTS" '
  length == $expected
  and all(.[];
    .status == "created" or .status == "duplicate"
  )
' "$EVIDENCE/receipts.jsonl" >/dev/null

echo "PASS: receipt count matches processed events"

echo "=== VERIFY CONTROLLED EVENT MARKERS ==="

jq -cse --arg marker "/bin/echo $MARKER" '
  first(.[] |
    select(
      .stream == "logs"
      and .event.Resource == $marker
    )
  ) // error("process marker missing")
' "$EVIDENCE/native-events.jsonl" \
  > "$EVIDENCE/process-native.json"

jq -cse '
  first(.[] |
    select(
      .stream == "alerts"
      and .event.PolicyName ==
        "sentinelops-audit-hostname-read"
    )
  ) // error("audit alert missing")
' "$EVIDENCE/native-events.jsonl" \
  > "$EVIDENCE/alert-native.json"

echo "PASS: live process event and audit alert captured"

normalize_event() {
  "$DIR/normalize-runtime-event" \
    --kubeconfig "$DIR/telemetry-reader.kubeconfig" \
    --context sentinelops-telemetry-reader \
    --cluster-id sentinelops-containment \
    --cluster-uid "$CLUSTER_UID" \
    --namespace runtime-test
}

# Calculate their expected IDs independently.
# This command normalizes only; it does not insert events.

normalize_event \
  < "$EVIDENCE/process-native.json" \
  > "$EVIDENCE/process-normalized.json"

normalize_event \
  < "$EVIDENCE/alert-native.json" \
  > "$EVIDENCE/alert-normalized.json"

PROCESS_ID="$(jq -er '.id' \
  "$EVIDENCE/process-normalized.json")"

ALERT_ID="$(jq -er '.id' \
  "$EVIDENCE/alert-normalized.json")"

jq -s -e \
  --arg process "$PROCESS_ID" \
  --arg alert "$ALERT_ID" '
    any(.[];
      .event_id == $process and .status == "created"
    )
    and
    any(.[];
      .event_id == $alert and .status == "created"
    )
' "$EVIDENCE/receipts.jsonl" >/dev/null

echo "PASS: controlled events automatically persisted"

echo "=== VERIFY POSTGRESQL ==="

RECEIPT_IDS="$(jq -cs '
  [.[].event_id] | unique
' "$EVIDENCE/receipts.jsonl")"

EXPECTED_ROWS="$(jq -er 'length' <<< "$RECEIPT_IDS")"

ACTUAL_ROWS="$(
  docker compose exec -T postgres \
    psql -X -qAt \
    -v ON_ERROR_STOP=1 \
    -v receipt_ids="$RECEIPT_IDS" \
    -U sentinelops \
    -d sentinelops <<'SQL'
SELECT COUNT(*)
FROM security_events e
JOIN detection_jobs j
    ON j.event_id = e.id
WHERE e.id IN (
    SELECT jsonb_array_elements_text(
        :'receipt_ids'::jsonb
    )
)
AND e.source = 'kubearmor-native'
AND e.cluster_id = 'sentinelops-containment'
AND e.payload->'workload'->>'namespace' = 'runtime-test'
AND e.payload->'workload'->>'pod_name' = 'runtime-probe'
AND e.payload->'attributes'->>'identity_status'
    = 'current_container_match';
SQL
)"

test "$ACTUAL_ROWS" = "$EXPECTED_ROWS"

echo "PASS: $ACTUAL_ROWS unique events and corresponding detection jobs verified"

echo "=========================================="
echo " SENTINELOPS LIVE INGESTION TEST PASSED"
echo "=========================================="

echo "Evidence: $EVIDENCE"

