#!/usr/bin/env bash

set -euo pipefail
umask 077

CONTAINMENT_DIR="$HOME/.local/share/sentinelops-containment"
PKI="$CONTAINMENT_DIR/hubble-pki.VsXsJF"

SERVER_NAME="sentinelops.hubble-relay.cilium.io"
PORT=34246

EVIDENCE="$(mktemp -d "$CONTAINMENT_DIR/hubble-reconnect.XXXXXX")"

PF_PID=""
COLLECTOR_PID=""

cctl() {
    kubectl \
        --kubeconfig "$CONTAINMENT_DIR/admin.kubeconfig" \
        --context kind-sentinelops-containment \
        "$@"
}

cleanup() {

    if [[ -n "$COLLECTOR_PID" ]]; then
        kill "$COLLECTOR_PID" 2>/dev/null || true
        wait "$COLLECTOR_PID" 2>/dev/null || true
    fi

    if [[ -n "$PF_PID" ]]; then
        kill "$PF_PID" 2>/dev/null || true
        wait "$PF_PID" 2>/dev/null || true
    fi
}

trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

fail() {
    echo "FAIL: $*" >&2
    echo "Evidence: $EVIDENCE" >&2
    exit 1
}

echo "Evidence: $EVIDENCE"

CLUSTER_UID="$(cat "$CONTAINMENT_DIR/cluster.uid")"

[[ "$CLUSTER_UID" == "$(cctl get namespace kube-system \
    -o jsonpath='{.metadata.uid}')" ]] \
    || fail "Cluster identity mismatch"

[[ -x "$CONTAINMENT_DIR/hubble-collector" ]] \
    || fail "Collector binary unavailable"

[[ -z "$(ss -H -ltn "sport = :$PORT")" ]] \
    || fail "Test port is already occupied"

TARGET_IP="$(cctl -n containment-test get pod containment-target \
    -o jsonpath='{.status.podIP}')"

[[ -n "$TARGET_IP" ]] || fail "Target Pod IP missing"

start_forward() {

    local log_file="$1"

    kubectl \
        --kubeconfig "$CONTAINMENT_DIR/admin.kubeconfig" \
        --context kind-sentinelops-containment \
        -n kube-system port-forward \
        --address 127.0.0.1 \
        deployment/hubble-relay \
        "${PORT}:4245" \
        > "$log_file" 2>&1 &

    PF_PID=$!

    for ((i=0; i<30; i++)); do

        kill -0 "$PF_PID" 2>/dev/null \
            || fail "Port-forward terminated"

        if grep -Fq "Forwarding from 127.0.0.1:${PORT}" \
            "$log_file"; then

            echo "PASS: Port-forward ready"
            return
        fi

        sleep 1

    done

    fail "Port-forward did not become ready"
}

matching_flow() {

    python3 - "$EVIDENCE/flows.jsonl" "$1" "$2" <<'PY'
import sys
import json
from datetime import datetime

def parse_timestamp(value):
    return datetime.fromisoformat(value.replace("Z", "+00:00"))

cutoff = parse_timestamp(sys.argv[2])
excluded = sys.argv[3]

with open(sys.argv[1]) as records:
    for line in records:
        try:
            envelope = json.loads(line)
            observed = parse_timestamp(envelope["observed_at"])
            flow = envelope["response"]["flow"]

            if (
                observed >= cutoff
                and envelope["flow_uuid"] != excluded
                and envelope["capture_mode"] == "live_grpc"
                and envelope["transport_authentication"] == "relay_tls_verified"
                and flow["source"]["namespace"] == "containment-test"
                and flow["destination"]["namespace"] == "containment-test"
                and flow["source"]["pod_name"] == "containment-probe"
                and flow["destination"]["pod_name"] == "containment-target"
                and flow["verdict"] == "FORWARDED"
                and flow.get("l4", {}).get("TCP", {}).get("destination_port") == 8080
            ):
                print(json.dumps(envelope))
                sys.exit(0)

        except (ValueError, KeyError, TypeError):
            continue

sys.exit(1)
PY
}

wait_for_flow() {

    local cutoff="$1"
    local excluded="$2"
    local result_file="$3"

    for ((i=0; i<45; i++)); do

        kill -0 "$COLLECTOR_PID" 2>/dev/null \
            || fail "Collector exited unexpectedly"

        cctl -n containment-test exec containment-probe -- \
            wget -q -T 5 -O /dev/null \
            "http://${TARGET_IP}:8080/" \
            || fail "Application connectivity disrupted"

        if matching_flow "$cutoff" "$excluded" > "$result_file"; then
            return
        fi

        sleep 1

    done

    fail "Expected network flow not captured"
}

echo "=== BASELINE ==="

start_forward "$EVIDENCE/port-forward-before.log"

"$CONTAINMENT_DIR/hubble-collector" \
    --address "127.0.0.1:${PORT}" \
    --server-name "$SERVER_NAME" \
    --ca "$PKI/ca.crt" \
    --cert "$PKI/client.crt" \
    --key "$PKI/client.key" \
    --cluster-id sentinelops-containment \
    --cluster-uid "$CLUSTER_UID" \
    --namespace containment-test \
    --timeout 240s \
    > "$EVIDENCE/flows.jsonl" \
    2> "$EVIDENCE/collector.log" &

COLLECTOR_PID=$!

echo "Collector PID: $COLLECTOR_PID"

BEFORE_START="$(date -u +%Y-%m-%dT%H:%M:%S.%NZ)"

wait_for_flow "$BEFORE_START" "" "$EVIDENCE/before.json"

BEFORE_ID="$(jq -er '.flow_uuid' "$EVIDENCE/before.json")"

echo "PASS: Baseline flow captured"

echo "=== DISCONNECT ==="

kill "$PF_PID"

wait "$PF_PID" 2>/dev/null || true

PF_PID=""

for ((i=0; i<20; i++)); do

    kill -0 "$COLLECTOR_PID" 2>/dev/null \
        || fail "Collector terminated after disconnect"

    if grep -Fq "Hubble stream disconnected" \
        "$EVIDENCE/collector.log"; then

        break
    fi

    sleep 1

done

grep -Fq "Hubble stream disconnected" \
    "$EVIDENCE/collector.log" \
    || fail "Disconnection not detected"

echo "PASS: Stream disconnection detected"

sleep 3

echo "=== RECONNECT ==="

start_forward "$EVIDENCE/port-forward-after.log"

AFTER_START="$(date -u +%Y-%m-%dT%H:%M:%S.%NZ)"

wait_for_flow "$AFTER_START" "$BEFORE_ID" "$EVIDENCE/after.json"

AFTER_ID="$(jq -er '.flow_uuid' "$EVIDENCE/after.json")"

[[ "$BEFORE_ID" != "$AFTER_ID" ]] \
    || fail "Recovery flow is not distinct"

echo "PASS: New flow captured after reconnection"

kill -0 "$COLLECTOR_PID" 2>/dev/null \
    || fail "Original collector process did not survive"

echo "PASS: Original collector process survived outage"

jq -s -e '
    any(.[]; .possible_observation_gap == true)
' "$EVIDENCE/collector.log" > /dev/null \
    || fail "Observation gap not reported"

echo "PASS: Possible observation gap reported"

echo "=== GRACEFUL SHUTDOWN ==="

kill -TERM "$COLLECTOR_PID"

wait "$COLLECTOR_PID" \
    || fail "Collector shutdown failed"

COLLECTOR_PID=""

echo "PASS: Collector shut down gracefully"

echo "=== FLOW TIMELINE ==="

jq -r '
    [
        .observed_at,
        .flow_uuid,
        .response.flow.verdict
    ] | @tsv
' "$EVIDENCE/before.json" "$EVIDENCE/after.json"

echo "=========================================="
echo " SENTINELOPS HUBBLE RECONNECTION PASSED"
echo "=========================================="
echo "Evidence: $EVIDENCE"
