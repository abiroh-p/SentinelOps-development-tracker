#!/usr/bin/env bash

set -euo pipefail

CONTAINMENT_DIR="${CONTAINMENT_DIR:-$HOME/.local/share/sentinelops-containment}"
KUBECONFIG_PATH="$CONTAINMENT_DIR/admin.kubeconfig"
CONTEXT="kind-sentinelops-containment"
NS="containment-test"
POLICY="sentinelops-test-quarantine"

cctl() {
    kubectl \
        --kubeconfig "$KUBECONFIG_PATH" \
        --context "$CONTEXT" \
        "$@"
}

EXPECTED_UID="$(cat "$CONTAINMENT_DIR/cluster.uid")"

ACTUAL_UID="$(
    cctl get namespace kube-system \
        -o jsonpath='{.metadata.uid}'
)"

if [[ -z "$EXPECTED_UID" || "$EXPECTED_UID" != "$ACTUAL_UID" ]]; then
    echo "FAIL: unexpected cluster identity"
    exit 1
fi

cctl -n "$NS" get pods \
    -l sentinelops-lab-role=target \
    -o json |
    jq -e '
        (.items | length) == 1
        and .items[0].metadata.name == "containment-target"
    ' >/dev/null

if [[ -n "$(cctl -n "$NS" get cnp "$POLICY" \
    --ignore-not-found -o name)" ]]; then
    echo "FAIL: quarantine policy already exists"
    exit 1
fi

EVIDENCE_DIR="$(mktemp -d "$CONTAINMENT_DIR/network-test.XXXXXX")"

echo "Evidence directory: $EVIDENCE_DIR"

TARGET_IP="$(
    cctl -n "$NS" get pod containment-target \
        -o jsonpath='{.status.podIP}'
)"

PEER_IP="$(
    cctl -n "$NS" get pod containment-peer \
        -o jsonpath='{.status.podIP}'
)"

: "${TARGET_IP:?Target IP required}"
: "${PEER_IP:?Peer IP required}"

snapshot() {
    cctl -n "$NS" get pods \
        -l sentinelops-lab-role \
        -o json |
        jq -c '[
            .items[] |
            {
                name: .metadata.name,
                uid: .metadata.uid,
                ip: .status.podIP,
                phase: .status.phase,
                restarts: [
                    .status.containerStatuses[]?.restartCount
                ]
            }
        ] | sort_by(.name)'
}

INITIAL_SNAPSHOT="$(snapshot)"

printf '%s\n' "$INITIAL_SNAPSHOT" \
    > "$EVIDENCE_DIR/workloads-before.json"

request() {
    local source="$1"
    local destination="$2"

    cctl --request-timeout=15s \
        -n "$NS" exec "$source" -- \
        sh -c '
            if wget -q -T 3 -O /dev/null "$1"; then
                echo REACHABLE
            else
                echo UNREACHABLE
            fi
        ' sh "http://$destination:8080"
}

expect() {
    local source="$1"
    local destination="$2"
    local expected="$3"
    local result

    for ((i=1; i<=10; i++)); do
        if ! result="$(request "$source" "$destination")"; then
            echo "FAIL: kubectl exec failed"
            return 1
        fi

        if [[ "$result" == "$expected" ]]; then
            echo "PASS: $source -> $destination: $result"
            return 0
        fi

        sleep 1
    done

    echo "FAIL: expected $expected, got $result"
    return 1
}

echo
echo "=== BASELINE ==="

expect containment-probe "$TARGET_IP" REACHABLE
expect containment-target "$PEER_IP" REACHABLE
expect containment-probe "$PEER_IP" REACHABLE

echo
echo "=== APPLY QUARANTINE ==="

cleanup() {
    cctl -n "$NS" delete cnp "$POLICY" \
        --ignore-not-found \
        --timeout=30s >/dev/null ||
        echo "WARNING: manual quarantine cleanup required" >&2
}

trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

START="$(date -u +%Y-%m-%dT%H:%M:%SZ)"

cctl create -f deploy/containment/quarantine-policy.yaml

expect containment-probe "$TARGET_IP" UNREACHABLE
expect containment-target "$PEER_IP" UNREACHABLE
expect containment-probe "$PEER_IP" REACHABLE

echo "PASS: unrelated workload connectivity preserved"

if [[ "$(snapshot)" != "$INITIAL_SNAPSHOT" ]]; then
    echo "FAIL: workload identity or restart state changed"
    exit 1
fi

echo "PASS: no workload recreation or restart observed"

echo
echo "=== HUBBLE EVIDENCE ==="

capture_drops() {
    local source="$1"
    local destination="$2"
    local file="$3"

    cctl -n kube-system exec \
        daemonset/cilium \
        -c cilium-agent \
        -- hubble observe \
        --since "$START" \
        --from-pod "$NS/$source" \
        --to-pod "$NS/$destination" \
        --verdict DROPPED \
        -o json > "$file"

    jq -s -e '
        any(.[];
            .flow.verdict == "DROPPED"
            and (
                .flow.drop_reason_desc == "POLICY_DENIED"
                or .flow.drop_reason_desc == "POLICY_DENY"
            )
        )
    ' "$file" >/dev/null
}

capture_drops \
    containment-probe \
    containment-target \
    "$EVIDENCE_DIR/ingress-drops.jsonl"

echo "PASS: Hubble ingress policy drop verified"

capture_drops \
    containment-target \
    containment-peer \
    "$EVIDENCE_DIR/egress-drops.jsonl"

echo "PASS: Hubble egress policy drop verified"

echo
echo "=== ROLLBACK ==="

cctl -n "$NS" delete cnp "$POLICY" --timeout=30s

trap - EXIT

expect containment-probe "$TARGET_IP" REACHABLE
expect containment-target "$PEER_IP" REACHABLE
expect containment-probe "$PEER_IP" REACHABLE

FINAL_SNAPSHOT="$(snapshot)"

printf '%s\n' "$FINAL_SNAPSHOT" \
    > "$EVIDENCE_DIR/workloads-after.json"

if [[ "$FINAL_SNAPSHOT" != "$INITIAL_SNAPSHOT" ]]; then
    echo "FAIL: workload identity changed during experiment"
    exit 1
fi

echo "PASS: workload connectivity restored"

echo
echo "=========================================="
echo " SENTINELOPS NETWORK CONTAINMENT PASSED"
echo "=========================================="
echo "Evidence directory: $EVIDENCE_DIR"
