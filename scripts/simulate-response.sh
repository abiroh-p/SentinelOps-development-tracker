#!/usr/bin/env bash

set -Eeuo pipefail

BASE_URL="http://127.0.0.1:8080"
FIXTURE="${SENTINELOPS_SIMULATION_FIXTURE:-tests/fixtures/kubearmor-process.json}"

: "${SENTINELOPS_ADMIN_TOKEN:?Load the admin token from .env first}"

RUN_ID="$(openssl rand -hex 12)"
EVIDENCE="$(mktemp -d)"

die() {
    echo "FAIL: $*" >&2
    echo "Evidence directory: $EVIDENCE" >&2
    exit 1
}

api() {
    printf 'Authorization: Bearer %s\n' \
        "$SENTINELOPS_ADMIN_TOKEN" |
    curl -sS --max-time 10 -H @- "$@"
}

check_json() {
    local file="$1"
    shift

    if ! jq -e "$@" "$file" >/dev/null; then
        cat "$file" >&2
        die "Unexpected response: $file"
    fi
}

echo "SentinelOps response simulation"
echo "Run ID: $RUN_ID"
echo "Evidence directory: $EVIDENCE"

# ---------------------------------------------------
# 1. Check service health
# ---------------------------------------------------

curl -fsS "$BASE_URL/healthz" | jq .
curl -fsS "$BASE_URL/readyz" | jq .

echo "PASS: service is healthy"

# ---------------------------------------------------
# 2. Generate synthetic security events
# ---------------------------------------------------

jq -e '
    has("event_id") and
    has("timestamp") and
    has("operation") and
    has("action") and
    has("resource")
' "$FIXTURE" >/dev/null ||
    die "Unexpected event fixture schema"

PROCESS_TIMESTAMP="$(date -u -d '2 seconds ago' \
    +'%Y-%m-%dT%H:%M:%S.%NZ')"

FILE_TIMESTAMP="$(date -u -d '1 second ago' \
    +'%Y-%m-%dT%H:%M:%S.%NZ')"

jq \
    --arg id "simulation-process-$RUN_ID" \
    --arg timestamp "$PROCESS_TIMESTAMP" \
    '
    .event_id = $id |
    .timestamp = $timestamp
    ' "$FIXTURE" > "$EVIDENCE/process.json"

jq \
    --arg id "simulation-file-$RUN_ID" \
    --arg timestamp "$FILE_TIMESTAMP" \
    '
    .event_id = $id |
    .timestamp = $timestamp |
    .operation = "File" |
    .action = "read" |
    .resource = "/etc/shadow" |
    if has("message")
    then .message = "Synthetic sensitive file access"
    else .
    end
    ' "$FIXTURE" > "$EVIDENCE/file.json"

echo "PASS: synthetic events generated"

# ---------------------------------------------------
# 3. Ingest events
# ---------------------------------------------------

for event_type in process file; do
    curl -sS --fail-with-body --max-time 10 \
        -H "Content-Type: application/json" \
        --data-binary "@$EVIDENCE/$event_type.json" \
        -o "$EVIDENCE/$event_type-response.json" \
        "$BASE_URL/api/v1/events/kubearmor"

    jq . "$EVIDENCE/$event_type-response.json"
done

PROCESS_ID="$(jq -er \
    '.event_id // .id // empty' \
    "$EVIDENCE/process-response.json")"

FILE_ID="$(jq -er \
    '.event_id // .id // empty' \
    "$EVIDENCE/file-response.json")"

[[ "$PROCESS_ID" =~ ^[a-f0-9]{64}$ ]] ||
    die "Invalid normalized process event ID"

[[ "$FILE_ID" =~ ^[a-f0-9]{64}$ ]] ||
    die "Invalid normalized file event ID"

echo "PASS: security events ingested"

# ---------------------------------------------------
# 4. Wait for the correlated incident
# ---------------------------------------------------

INCIDENT_ID=""

for attempt in $(seq 1 30); do

    INCIDENT_ID="$(
        docker compose exec -T postgres \
            psql -X -qAt \
            -v ON_ERROR_STOP=1 \
            -v process_id="$PROCESS_ID" \
            -v file_id="$FILE_ID" \
            -U sentinelops \
            -d sentinelops <<'SQL'
SELECT DISTINCT i.id
FROM incidents i
JOIN incident_findings ip
    ON ip.incident_id = i.id
JOIN detection_findings fp
    ON fp.id = ip.finding_id
JOIN incident_findings ifile
    ON ifile.incident_id = i.id
JOIN detection_findings ff
    ON ff.id = ifile.finding_id
WHERE fp.event_id = :'process_id'
  AND ff.event_id = :'file_id';
SQL
    )"

    if [[ "$INCIDENT_ID" =~ ^[a-f0-9]{64}$ ]]; then
        break
    fi

    if [[ -n "$INCIDENT_ID" ]]; then
        die "Unexpected or ambiguous incident ID"
    fi

    sleep 1
done

[[ "$INCIDENT_ID" =~ ^[a-f0-9]{64}$ ]] ||
    die "Correlated incident was not created"

echo "PASS: correlated incident generated"
echo "Incident ID: $INCIDENT_ID"

# ---------------------------------------------------
# 5. Validate incident risk
# ---------------------------------------------------

api --fail-with-body \
    -o "$EVIDENCE/incident-open.json" \
    "$BASE_URL/api/v1/incidents/$INCIDENT_ID"

check_json "$EVIDENCE/incident-open.json" '
    .status == "open" and
    .risk.score == 85 and
    .risk.provisional == false
'

jq . "$EVIDENCE/incident-open.json"

INCIDENT_VERSION="$(jq -er '.version' \
    "$EVIDENCE/incident-open.json")"

echo "PASS: incident risk score is 85"

# ---------------------------------------------------
# 6. Verify policy denies response for an open incident
# ---------------------------------------------------

REQUEST_BODY="$(jq -n \
    --argjson version "$INCIDENT_VERSION" \
    '{
        expected_version: $version,
        action: "isolate_pod"
    }')"

HTTP_CODE="$(api \
    -o "$EVIDENCE/policy-denial.json" \
    -w '%{http_code}' \
    -H "Content-Type: application/json" \
    --data-binary "$REQUEST_BODY" \
    "$BASE_URL/api/v1/incidents/$INCIDENT_ID/response-plans")"

[[ "$HTTP_CODE" == "403" ]] ||
    die "Expected policy denial HTTP 403, got $HTTP_CODE"

check_json "$EVIDENCE/policy-denial.json" '
    .decision.plan_allowed == false and
    .record == null
'

echo "PASS: open incident response denied by policy"

# ---------------------------------------------------
# 7. Transition incident to investigating
# ---------------------------------------------------

TRANSITION_BODY="$(jq -n \
    --argjson version "$INCIDENT_VERSION" \
    '{
        expected_version: $version,
        status: "investigating",
        reason: "Controlled response simulation"
    }')"

api --fail-with-body \
    -H "Content-Type: application/json" \
    --data-binary "$TRANSITION_BODY" \
    -o "$EVIDENCE/incident-investigating.json" \
    "$BASE_URL/api/v1/incidents/$INCIDENT_ID/transitions"

check_json "$EVIDENCE/incident-investigating.json" '
    .status == "investigating"
'

INCIDENT_VERSION="$(jq -er '.version' \
    "$EVIDENCE/incident-investigating.json")"

echo "PASS: incident transitioned to investigating"

# ---------------------------------------------------
# 8. Request a dry-run response plan
# ---------------------------------------------------

REQUEST_BODY="$(jq -n \
    --argjson version "$INCIDENT_VERSION" \
    '{
        expected_version: $version,
        action: "isolate_pod"
    }')"

PLAN_URL="$BASE_URL/api/v1/incidents/$INCIDENT_ID/response-plans"

api --fail-with-body \
    -H "Content-Type: application/json" \
    --data-binary "$REQUEST_BODY" \
    -o "$EVIDENCE/plan-request.json" \
    "$PLAN_URL"

check_json "$EVIDENCE/plan-request.json" '
    .decision.plan_allowed == true and
    .record.status == "pending_approval" and
    .record.version == 1 and
    .record.plan.mode == "dry_run" and
    .record.plan.execution_allowed == false
'

PLAN_ID="$(jq -er '.record.plan.id' \
    "$EVIDENCE/plan-request.json")"

PLAN_VERSION="$(jq -er '.record.version' \
    "$EVIDENCE/plan-request.json")"

[[ "$PLAN_ID" =~ ^[a-f0-9]{64}$ ]] ||
    die "Invalid response plan ID"

echo "PASS: response plan persisted"
echo "Plan ID: $PLAN_ID"

# ---------------------------------------------------
# 9. Verify idempotent plan creation
# ---------------------------------------------------

api --fail-with-body \
    -H "Content-Type: application/json" \
    --data-binary "$REQUEST_BODY" \
    -o "$EVIDENCE/duplicate-plan.json" \
    "$PLAN_URL"

check_json "$EVIDENCE/duplicate-plan.json" \
    --arg id "$PLAN_ID" '
        .record.plan.id == $id and
        .record.version == 1
    '

echo "PASS: duplicate plan request is idempotent"

# ---------------------------------------------------
# 10. Retrieve the persisted plan
# ---------------------------------------------------

api --fail-with-body \
    -o "$EVIDENCE/plan-pending.json" \
    "$BASE_URL/api/v1/response-plans/$PLAN_ID"

check_json "$EVIDENCE/plan-pending.json" '
    .status == "pending_approval" and
    .version == 1
'

echo "PASS: persisted response plan retrieved"

# ---------------------------------------------------
# 11. Approve the response plan
# ---------------------------------------------------

REVIEW_BODY="$(jq -n \
    --argjson version "$PLAN_VERSION" \
    --arg reason "Approved dry-run simulation $RUN_ID" \
    '{
        expected_version: $version,
        decision: "approve",
        reason: $reason
    }')"

REVIEW_URL="$BASE_URL/api/v1/response-plans/$PLAN_ID/reviews"

api --fail-with-body \
    -H "Content-Type: application/json" \
    --data-binary "$REVIEW_BODY" \
    -o "$EVIDENCE/plan-approved.json" \
    "$REVIEW_URL"

check_json "$EVIDENCE/plan-approved.json" '
    .status == "approved" and
    .version == 2 and
    .plan.mode == "dry_run" and
    .plan.execution_allowed == false
'

echo "PASS: response plan approved"

# ---------------------------------------------------
# 12. Verify repeated review is rejected
# ---------------------------------------------------

HTTP_CODE="$(api \
    -o "$EVIDENCE/repeated-review.json" \
    -w '%{http_code}' \
    -H "Content-Type: application/json" \
    --data-binary "$REVIEW_BODY" \
    "$REVIEW_URL")"

[[ "$HTTP_CODE" == "409" ]] ||
    die "Expected version conflict HTTP 409, got $HTTP_CODE"

echo "PASS: outdated review rejected"

# ---------------------------------------------------
# 13. Retrieve and validate audit history
# ---------------------------------------------------

api --fail-with-body \
    -o "$EVIDENCE/response-audit.json" \
    "$BASE_URL/api/v1/response-plans/$PLAN_ID/audit"

check_json "$EVIDENCE/response-audit.json" '
    length == 2 and
    .[0].action == "approved" and
    .[0].actor_id == "local-admin" and
    .[0].plan_version == 2 and
    .[1].action == "requested" and
    .[1].plan_version == 1
'

jq . "$EVIDENCE/response-audit.json"

echo "PASS: complete response audit verified"

echo
echo "=========================================="
echo " SENTINELOPS SIMULATION PASSED"
echo "=========================================="
echo "Incident ID: $INCIDENT_ID"
echo "Plan ID: $PLAN_ID"
echo "Risk score: 85"
echo "Response status: approved"
echo "Execution enabled: false"
echo "Evidence directory: $EVIDENCE"
