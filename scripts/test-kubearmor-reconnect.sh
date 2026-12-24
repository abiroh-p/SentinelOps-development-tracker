#!/usr/bin/env bash

set -euo pipefail
umask 077

DIR="$HOME/.local/share/sentinelops-containment"
PORT=33269

KUBE=(
  kubectl
  --kubeconfig "$DIR/admin.kubeconfig"
  --context kind-sentinelops-containment
)

EVIDENCE="$(mktemp -d "$DIR/reconnect-test.XXXXXX")"

EVENTS="$EVIDENCE/events.jsonl"
LOG="$EVIDENCE/collector.log"

FORWARD_PID=""
COLLECTOR_PID=""

cleanup() {
  for pid in "$COLLECTOR_PID" "$FORWARD_PID"; do
    if [ -n "$pid" ]; then
      kill "$pid" 2>/dev/null || true
      wait "$pid" 2>/dev/null || true
    fi
  done
}

trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

test "$(cat "$DIR/cluster.uid")" = \
  "$("${KUBE[@]}" get namespace kube-system \
    -o jsonpath='{.metadata.uid}')"

if [ -n "$(ss -H -ltn "sport = :$PORT")" ]; then
  echo "FAIL: port $PORT already in use"
  exit 1
fi

start_forward() {
  local phase="$1"

  "${KUBE[@]}" -n kubearmor port-forward \
    --address 127.0.0.1 \
    deployment/kubearmor-relay \
    "$PORT:32767" \
    > "$EVIDENCE/forward-$phase.log" 2>&1 &

  FORWARD_PID=$!

  for i in $(seq 1 20); do
    kill -0 "$FORWARD_PID"

    if grep -q "Forwarding from" \
      "$EVIDENCE/forward-$phase.log"; then
      echo "PASS: port-forward ready"
      return 0
    fi

    sleep 1
  done

  echo "FAIL: port-forward not ready"
  return 1
}

probe() {
  local marker="$1"
  local baseline="$2"

  for i in $(seq 1 30); do
    kill -0 "$COLLECTOR_PID"

    timeout 8s "${KUBE[@]}" -n runtime-test \
      exec runtime-probe -- /bin/echo "$marker" >/dev/null

    timeout 8s "${KUBE[@]}" -n runtime-test \
      exec runtime-probe -- /bin/cat /etc/hostname >/dev/null

    sleep 2

    if jq -s -e \
      --arg marker "/bin/echo $marker" \
      --argjson baseline "$baseline" '
        any(.[];
          .stream == "logs"
          and .event.Resource == $marker
        )
        and
        ([.[] | select(
          .stream == "alerts"
          and .event.PolicyName ==
            "sentinelops-audit-hostname-read"
        )] | length > $baseline)
      ' "$EVENTS" >/dev/null 2>&1; then

      echo "PASS: $marker and audit alert"
      return 0
    fi
  done

  echo "FAIL: expected telemetry not received"
  return 1
}

echo "Evidence: $EVIDENCE"

echo "=== BASELINE ==="

start_forward before

"$DIR/kubearmor-collector" \
  --address "127.0.0.1:$PORT" \
  --cluster-id sentinelops-containment \
  --cluster-uid "$(cat "$DIR/cluster.uid")" \
  --namespace runtime-test \
  --pod runtime-probe \
  --allow-insecure-local-lab \
  > "$EVENTS" 2> "$LOG" &

COLLECTOR_PID=$!

echo "Collector PID: $COLLECTOR_PID"

probe SENTINELOPS_BEFORE_RECONNECT 0

AUDIT_COUNT="$(jq -s '
  [.[] | select(
    .stream == "alerts"
    and .event.PolicyName == "sentinelops-audit-hostname-read"
  )] | length
' "$EVENTS")"

LOG_LINES="$(wc -l < "$LOG")"

echo "=== DISCONNECT ==="

kill "$FORWARD_PID"
wait "$FORWARD_PID" 2>/dev/null || true
FORWARD_PID=""

DISCONNECTED=false

for i in $(seq 1 30); do
  if tail -n "+$((LOG_LINES + 1))" "$LOG" |
    grep -F "Collector stream disconnected" >/dev/null; then

    DISCONNECTED=true
    break
  fi

  sleep 1
done

if [ "$DISCONNECTED" != true ]; then
  echo "FAIL: collector did not report disconnection"
  tail -n 20 "$LOG"
  exit 1
fi

echo "PASS: disconnection detected"

sleep 5

echo "=== RECONNECT ==="

start_forward after

probe SENTINELOPS_AFTER_RECONNECT "$AUDIT_COUNT"

kill -0 "$COLLECTOR_PID"

echo "PASS: original collector PID survived outage"

kill "$COLLECTOR_PID"
wait "$COLLECTOR_PID" 2>/dev/null || true
COLLECTOR_PID=""

echo "=== EVENT TIMELINE ==="

jq -r '
  select(
    .event.Resource == "/bin/echo SENTINELOPS_BEFORE_RECONNECT"
    or
    .event.Resource == "/bin/echo SENTINELOPS_AFTER_RECONNECT"
  ) |
  [.received_at, .stream, .event.Resource] |
  @tsv
' "$EVENTS"

echo "=========================================="
echo " SENTINELOPS RECONNECTION TEST PASSED"
echo "=========================================="
echo "Evidence: $EVIDENCE"

