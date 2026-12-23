#!/usr/bin/env bash

set -euo pipefail

: "${SENTINELOPS_ADMIN_TOKEN:?Admin token required}"
: "${LAB_DIR:?LAB_DIR required}"

BASE_URL="http://127.0.0.1:8080"

EVIDENCE_DIR="$(mktemp -d "$LAB_DIR/queued-response.XXXXXX")"

api() {
    printf 'Authorization: Bearer %s\n' \
        "$SENTINELOPS_ADMIN_TOKEN" |
        curl \
            --silent \
            --show-error \
            --fail-with-body \
            --max-time 10 \
            --header @- \
            "$@"
}

echo "SentinelOps asynchronous simulation"
echo "Evidence directory: $EVIDENCE_DIR"

SENTINELOPS_SIMULATION_FIXTURE="$LAB_DIR/real-workload-fixture.json" \
    ./scripts/simulate-response.sh 2>&1 |
    tee "$EVIDENCE_DIR/response-plan.log"

PLAN_ID="$(
    sed -n 's/^Plan ID: //p' \
        "$EVIDENCE_DIR/response-plan.log" |
        tail -n 1
)"

if [[ ! "$PLAN_ID" =~ ^[0-9a-f]{64}$ ]]; then
    echo "FAIL: approved plan ID missing"
    exit 1
fi

echo "PASS: approved response plan generated"

api \
    -X POST \
    -H 'Content-Type: application/json' \
    -d '{"expected_version":2}' \
    "$BASE_URL/api/v1/response-plans/$PLAN_ID/simulations" |
    tee "$EVIDENCE_DIR/enqueue.json"

JOB_ID="$(jq -er '.id' "$EVIDENCE_DIR/enqueue.json")"

if [[ ! "$JOB_ID" =~ ^[0-9a-f]{64}$ ]]; then
    echo "FAIL: invalid simulation job ID"
    exit 1
fi

jq -e \
    --arg plan "$PLAN_ID" \
    '.plan_id == $plan
     and .plan_version == 2
     and .mode == "simulation"' \
    "$EVIDENCE_DIR/enqueue.json" >/dev/null

echo "PASS: simulation job enqueued"

STATUS=""

for ((i=1; i<=120; i++)); do

    api \
        "$BASE_URL/api/v1/simulation-jobs/$JOB_ID" \
        > "$EVIDENCE_DIR/job.json"

    STATUS="$(jq -er '.status' "$EVIDENCE_DIR/job.json")"

    echo "Job status: $STATUS"

    case "$STATUS" in
        simulated)
            break
            ;;
        failed|blocked)
            jq . "$EVIDENCE_DIR/job.json"
            echo "FAIL: simulation reached terminal $STATUS"
            exit 1
            ;;
    esac

    sleep 1
done

if [[ "$STATUS" != "simulated" ]]; then
    echo "FAIL: simulation did not finish in time"
    exit 1
fi

EXPECTED_POD_UID="$(
    jq -er '.pod_uid' \
        "$LAB_DIR/real-workload-fixture.json"
)"

jq -e \
    --arg pod "$EXPECTED_POD_UID" \
    '
    .status == "simulated"
    and .receipt.simulation_id == .id
    and .receipt.plan_id == .plan_id
    and .receipt.plan_version == .plan_version
    and .receipt.target.pod_uid == $pod
    and .receipt.mode == "simulation"
    and .receipt.mutation_performed == false
    and .receipt.containment_verified == false
    ' \
    "$EVIDENCE_DIR/job.json" >/dev/null

echo "PASS: valid simulation receipt persisted"

api \
    -X POST \
    -H 'Content-Type: application/json' \
    -d '{"expected_version":2}' \
    "$BASE_URL/api/v1/response-plans/$PLAN_ID/simulations" \
    > "$EVIDENCE_DIR/duplicate.json"

FINAL_VERSION="$(jq -er '.version' "$EVIDENCE_DIR/job.json")"

jq -e \
    --arg job "$JOB_ID" \
    --argjson version "$FINAL_VERSION" \
    '.id == $job
     and .status == "simulated"
     and .version == $version' \
    "$EVIDENCE_DIR/duplicate.json" >/dev/null

echo "PASS: duplicate submission is idempotent"

api \
    "$BASE_URL/api/v1/simulation-jobs/$JOB_ID/audit" |
    tee "$EVIDENCE_DIR/audit.json"

jq -e \
    --arg job "$JOB_ID" \
    '
    length >= 3
    and .[0].action == "queued"
    and .[-1].action == "simulated"
    and all(.[]; .job_id == $job)
    and ([.[].job_version] == [range(1; length+1)])
    ' \
    "$EVIDENCE_DIR/audit.json" >/dev/null

echo "PASS: ordered and complete audit verified"

HTTP_STATUS="$(
    curl \
        --silent \
        --show-error \
        --max-time 10 \
        --output "$EVIDENCE_DIR/unauthorized.json" \
        --write-out '%{http_code}' \
        "$BASE_URL/api/v1/simulation-jobs/$JOB_ID"
)"

if [[ "$HTTP_STATUS" != "401" ]]; then
    echo "FAIL: unauthenticated request accepted"
    exit 1
fi

echo "PASS: unauthenticated retrieval rejected"

echo
echo "=========================================="
echo " SENTINELOPS ASYNC SIMULATION PASSED"
echo "=========================================="
echo "Plan ID: $PLAN_ID"
echo "Job ID: $JOB_ID"
echo "Status: $STATUS"
echo "Kubernetes mutation: false"
echo "Evidence directory: $EVIDENCE_DIR"
