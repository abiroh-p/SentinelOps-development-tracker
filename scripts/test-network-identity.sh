#!/usr/bin/env bash

set -Eeuo pipefail
umask 077

CONTAINMENT_DIR="${CONTAINMENT_DIR:-$HOME/.local/share/sentinelops-containment}"
HUBBLE_PKI="${HUBBLE_PKI:-$CONTAINMENT_DIR/hubble-pki.VsXsJF}"
SERVER_NAME="${HUBBLE_SERVER_NAME:-sentinelops.hubble-relay.cilium.io}"

CLUSTER_ID="sentinelops-containment"
NAMESPACE="containment-test"
PORT=34247

ADMIN=(
    kubectl
    --kubeconfig "$CONTAINMENT_DIR/admin.kubeconfig"
    --context kind-sentinelops-containment
)

READER=(
    kubectl
    --kubeconfig "$CONTAINMENT_DIR/network-reader.kubeconfig"
    --context sentinelops-network-reader
)

EVIDENCE="$(mktemp -d "$CONTAINMENT_DIR/network-identity-test.XXXXXX")"
BUILD_DIR="$(mktemp -d "$CONTAINMENT_DIR/.network-identity-build.XXXXXX")"

FORWARD_PID=""
COLLECTOR_PID=""

cleanup() {
    if [[ -n "$COLLECTOR_PID" ]]; then
        kill "$COLLECTOR_PID" 2>/dev/null || true
        wait "$COLLECTOR_PID" 2>/dev/null || true
    fi

    if [[ -n "$FORWARD_PID" ]]; then
        kill "$FORWARD_PID" 2>/dev/null || true
        wait "$FORWARD_PID" 2>/dev/null || true
    fi

    rm -f -- "$BUILD_DIR/hubble-collector"
    rm -f -- "$BUILD_DIR/resolve-network-identity"
    rmdir "$BUILD_DIR" 2>/dev/null || true
}

trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

fail() {
    echo "FAIL: $1" >&2
    echo "Evidence: $EVIDENCE" >&2
    exit 1
}

echo "Evidence: $EVIDENCE"

echo "=== PREFLIGHT ==="

CLUSTER_UID="$(cat "$CONTAINMENT_DIR/cluster.uid")"

[[ -n "$CLUSTER_UID" ]] || fail "Cluster UID missing"

ACTUAL_CLUSTER_UID="$(
    "${ADMIN[@]}" get namespace kube-system \
        -o jsonpath='{.metadata.uid}'
)"

[[ "$ACTUAL_CLUSTER_UID" == "$CLUSTER_UID" ]] \
    || fail "Incorrect Kubernetes cluster"

READER_CLUSTER_UID="$(
    "${READER[@]}" get namespace kube-system \
        -o jsonpath='{.metadata.uid}'
)"

[[ "$READER_CLUSTER_UID" == "$CLUSTER_UID" ]] \
    || fail "Incorrect reader cluster binding"

echo "PASS: Cluster identity verified"

for file in ca.crt client.crt client.key; do
    [[ -r "$HUBBLE_PKI/$file" ]] \
        || fail "Required TLS file unavailable: $file"
done

SOURCE_UID="$(
    "${READER[@]}" -n "$NAMESPACE" get pod containment-probe \
        -o jsonpath='{.metadata.uid}'
)"

DESTINATION_UID="$(
    "${READER[@]}" -n "$NAMESPACE" get pod containment-target \
        -o jsonpath='{.metadata.uid}'
)"

TARGET_IP="$(
    "${READER[@]}" -n "$NAMESPACE" get pod containment-target \
        -o jsonpath='{.status.podIP}'
)"

[[ -n "$SOURCE_UID" && -n "$DESTINATION_UID" && -n "$TARGET_IP" ]] \
    || fail "Incomplete workload identity"

"${READER[@]}" -n "$NAMESPACE" get ciliumendpoint \
    containment-probe -o json > "$EVIDENCE/source-endpoint.json"

"${READER[@]}" -n "$NAMESPACE" get ciliumendpoint \
    containment-target -o json > "$EVIDENCE/destination-endpoint.json"

echo "PASS: Restricted reader can retrieve workload identities"

echo "=== BUILD ==="

go build -o "$BUILD_DIR/hubble-collector" \
    ./cmd/hubble-collector

go build -o "$BUILD_DIR/resolve-network-identity" \
    ./cmd/resolve-network-identity

echo "PASS: Collector and resolver built"

echo "=== START HUBBLE CONNECTION ==="

if [[ -n "$(ss -H -ltn "sport = :$PORT")" ]]; then
    fail "Test port $PORT is already occupied"
fi

"${ADMIN[@]}" -n kube-system port-forward \
    --address 127.0.0.1 \
    deployment/hubble-relay \
    "$PORT:4245" \
    > "$EVIDENCE/port-forward.log" 2>&1 &

FORWARD_PID=$!

wait_for_log() {
    local file="$1"
    local marker="$2"
    local pid="$3"

    for ((i=0; i<80; i++)); do
        kill -0 "$pid" 2>/dev/null || return 1

        if grep -Fq -- "$marker" "$file" 2>/dev/null; then
            return 0
        fi

        sleep 0.25
    done

    return 1
}

wait_for_log \
    "$EVIDENCE/port-forward.log" \
    "Forwarding from 127.0.0.1:$PORT" \
    "$FORWARD_PID" \
    || fail "Port-forward unavailable"

echo "PASS: Port-forward ready"

"$BUILD_DIR/hubble-collector" \
    --address "127.0.0.1:$PORT" \
    --server-name "$SERVER_NAME" \
    --ca "$HUBBLE_PKI/ca.crt" \
    --cert "$HUBBLE_PKI/client.crt" \
    --key "$HUBBLE_PKI/client.key" \
    --cluster-id "$CLUSTER_ID" \
    --cluster-uid "$CLUSTER_UID" \
    --namespace "$NAMESPACE" \
    --count 0 \
    --timeout 90s \
    > "$EVIDENCE/flows.jsonl" \
    2> "$EVIDENCE/collector.log" &

COLLECTOR_PID=$!

wait_for_log \
    "$EVIDENCE/collector.log" \
    "Hubble flow subscription opened" \
    "$COLLECTOR_PID" \
    || fail "Collector subscription unavailable"

echo "PASS: Authenticated Hubble subscription opened"

echo "=== GENERATE CONTROLLED NETWORK TRAFFIC ==="

"${ADMIN[@]}" -n "$NAMESPACE" exec containment-probe -- \
    wget -q -T 5 -O /dev/null \
    "http://$TARGET_IP:8080/"

echo "PASS: Controlled HTTP request succeeded"

FLOW_FOUND=false

for ((i=0; i<40; i++)); do
    if jq -cse '
        first(.[] |
            select(
                .response.flow.source.pod_name == "containment-probe"
                and .response.flow.destination.pod_name == "containment-target"
                and .response.flow.l4.TCP.destination_port == 8080
                and .response.flow.verdict == "FORWARDED"
            )
        ) // empty
    ' "$EVIDENCE/flows.jsonl" \
        > "$EVIDENCE/selected-flow.json" 2>/dev/null
    then
        FLOW_FOUND=true
        break
    fi

    sleep 0.25
done

[[ "$FLOW_FOUND" == "true" ]] || fail "Matching flow not captured"

echo "PASS: Fresh forwarded network observation captured"

resolve() {
    "$BUILD_DIR/resolve-network-identity" \
        --kubeconfig "$CONTAINMENT_DIR/network-reader.kubeconfig" \
        --context sentinelops-network-reader \
        --cluster-id "$CLUSTER_ID" \
        --cluster-uid "$CLUSTER_UID" \
        --namespace "$NAMESPACE" \
        < "$1"
}

echo "=== VERIFY LIVE NETWORK IDENTITY ==="

resolve "$EVIDENCE/selected-flow.json" \
    > "$EVIDENCE/verified-identity.json" \
    2> "$EVIDENCE/identity-error.log" \
    || {
        cat "$EVIDENCE/identity-error.log"
        fail "Live identity resolution failed"
    }

jq -e \
    --arg source "$SOURCE_UID" \
    --arg destination "$DESTINATION_UID" \
    --arg cluster "$CLUSTER_UID" '
        .identity_status == "current_endpoint_match"
        and .cluster_uid == $cluster
        and .source.pod_uid == $source
        and .destination.pod_uid == $destination
    ' "$EVIDENCE/verified-identity.json" > /dev/null \
    || fail "Resolved identities do not match Kubernetes"

echo "PASS: Source and destination workload identities verified"

expect_rejection() {
    local file="$1"
    local label="$2"
    local pattern="$3"

    if resolve "$file" \
        > "$file.output" \
        2> "$file.error"
    then
        fail "$label was incorrectly accepted"
    fi

    if ! grep -Eiq -- "$pattern" "$file.error"; then
        cat "$file.error"
        fail "$label rejected for an unexpected reason"
    fi

    echo "PASS: $label rejected"
}

echo "=== NEGATIVE IDENTITY TESTS ==="

jq '.response.flow.source.ID += 1' \
    "$EVIDENCE/selected-flow.json" \
    > "$EVIDENCE/incorrect-endpoint.json"

expect_rejection \
    "$EVIDENCE/incorrect-endpoint.json" \
    "Incorrect endpoint ID" \
    'endpoint.*id.*mismatch'

jq '.response.flow.IP.source = "192.0.2.123"' \
    "$EVIDENCE/selected-flow.json" \
    > "$EVIDENCE/incorrect-ip.json"

expect_rejection \
    "$EVIDENCE/incorrect-ip.json" \
    "Incorrect workload IP" \
    'IP.*(mismatch|does not match|not found|not present)'

jq '.cluster_uid = "incorrect-cluster-uid"' \
    "$EVIDENCE/selected-flow.json" \
    > "$EVIDENCE/incorrect-cluster.json"

expect_rejection \
    "$EVIDENCE/incorrect-cluster.json" \
    "Incorrect cluster UID" \
    'cluster identity mismatch'

STALE_TIME="$(date -u -d '2 minutes ago' +%Y-%m-%dT%H:%M:%SZ)"

jq --arg stale "$STALE_TIME" '
    .observed_at = $stale
    | .response.flow.time = $stale
    | .response.time = $stale
' "$EVIDENCE/selected-flow.json" \
    > "$EVIDENCE/stale-observation.json"

expect_rejection \
    "$EVIDENCE/stale-observation.json" \
    "Stale network observation" \
    'stale|too old|older than|freshness|observation age|outside.*window|expired'

echo "=== VERIFIED WORKLOADS ==="

jq '{
    cluster_id,
    identity_status,
    observed_at,
    verified_at,
    source,
    destination
}' "$EVIDENCE/verified-identity.json"

echo "=========================================="
echo " SENTINELOPS NETWORK IDENTITY TEST PASSED"
echo "=========================================="
echo "Evidence: $EVIDENCE"
