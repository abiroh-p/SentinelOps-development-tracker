#!/usr/bin/env bash

set -euo pipefail
umask 077

CONTAINMENT_DIR="$HOME/.local/share/sentinelops-containment"

ADMIN="$CONTAINMENT_DIR/admin.kubeconfig"
OUTPUT="$CONTAINMENT_DIR/network-reader.kubeconfig"

cctl() {
    kubectl \
        --kubeconfig "$ADMIN" \
        --context kind-sentinelops-containment \
        "$@"
}

EXPECTED_UID="$(cat "$CONTAINMENT_DIR/cluster.uid")"

ACTUAL_UID="$(cctl get namespace kube-system \
    -o jsonpath='{.metadata.uid}')"

if [[ "$EXPECTED_UID" != "$ACTUAL_UID" ]]; then
    echo "FAIL: Cluster identity mismatch" >&2
    exit 1
fi

WORK="$(mktemp -d "$CONTAINMENT_DIR/network-reader-refresh.XXXXXX")"

cleanup() {
    rm -f "$WORK/cluster.json" \
          "$WORK/token" \
          "$WORK/config.json"

    rmdir "$WORK"
}

trap cleanup EXIT

cctl config view --raw --minify --flatten -o json |
jq -e '
    .clusters[0].cluster |
    if
        (.server | startswith("https://"))
        and (."certificate-authority-data" | length > 0)
        and (."insecure-skip-tls-verify" != true)
    then
        {
            server,
            "certificate-authority-data": ."certificate-authority-data"
        }
    else
        error("Verified API server configuration required")
    end
' > "$WORK/cluster.json"

cctl -n containment-test create token \
    sentinelops-network-reader \
    --duration=1h \
    > "$WORK/token"

python3 - "$WORK" <<'PY'
import sys
import json
from pathlib import Path

root = Path(sys.argv[1])

cluster = json.loads(
    (root / "cluster.json").read_text()
)

token = (root / "token").read_text().strip()

if not token or len(token.split(".")) != 3:
    raise SystemExit("Invalid ServiceAccount token")

config = {
    "apiVersion": "v1",
    "kind": "Config",
    "clusters": [
        {
            "name": "sentinelops-containment",
            "cluster": cluster,
        }
    ],
    "users": [
        {
            "name": "sentinelops-network-reader",
            "user": {
                "token": token,
            },
        }
    ],
    "contexts": [
        {
            "name": "sentinelops-network-reader",
            "context": {
                "cluster": "sentinelops-containment",
                "user": "sentinelops-network-reader",
                "namespace": "containment-test",
            },
        }
    ],
    "current-context": "sentinelops-network-reader",
}

output = root / "config.json"

output.write_text(json.dumps(config, indent=2) + "\n")
output.chmod(0o600)
PY

READER_UID="$(
    kubectl \
        --kubeconfig "$WORK/config.json" \
        --context sentinelops-network-reader \
        get namespace kube-system \
        -o jsonpath='{.metadata.uid}'
)"

if [[ "$READER_UID" != "$EXPECTED_UID" ]]; then
    echo "FAIL: Restricted reader cluster mismatch" >&2
    exit 1
fi

mv -f "$WORK/config.json" "$OUTPUT"

echo "PASS: Restricted network reader configured"
echo "Kubeconfig: $OUTPUT"
echo "Requested token lifetime: 1 hour"
