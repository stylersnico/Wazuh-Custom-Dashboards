#!/usr/bin/env bash
# Install or update the wcd-* dashboards. Run as root on the Wazuh server
# (all-in-one 4.14): talks to the local indexer with its admin client
# certificate, like Wazuh's own tooling. Idempotent: fixed object IDs, a re-run
# overwrites them. Stops at the first error.
#
#   ./install.sh                 every dashboard in dashboards/
#   ./install.sh web_attacks     only some of them
set -euo pipefail
cd "$(dirname "$0")"

CERTS=${CERTS:-/etc/wazuh-indexer/certs}
INDEXER=${INDEXER:-https://127.0.0.1:9200}

idx() {
    curl -sS --fail-with-body --cert "$CERTS/admin.pem" --key "$CERTS/admin-key.pem" \
         --cacert "$CERTS/root-ca.pem" "$@"
}

if [ $# -gt 0 ]; then
    names=("$@")
else
    names=()
    for f in dashboards/*.py; do
        [ "$(basename "$f")" = common.py ] || names+=("$(basename "$f" .py)")
    done
fi

body=$(mktemp)
trap 'rm -f "$body"' EXIT

for name in "${names[@]}"; do
    python3 "dashboards/$name.py" > "$body"
    objects=$(( $(wc -l < "$body") / 2 ))
    resp=$(idx -H 'Content-Type: application/x-ndjson' -X POST \
               "$INDEXER/.kibana/_bulk?refresh=true" --data-binary @"$body")
    # _bulk answers 200 even when single objects fail: read "errors".
    if ! printf '%s' "$resp" | python3 -c 'import json,sys; sys.exit(1 if json.load(sys.stdin)["errors"] else 0)'; then
        echo "error: $name: the indexer rejected some objects:" >&2
        printf '%s' "$resp" | python3 -c '
import json, sys
for item in json.load(sys.stdin)["items"]:
    r = item["index"]
    if "error" in r:
        print("  ", r["_id"], r["error"].get("reason"), file=sys.stderr)'
        exit 1
    fi
    echo "installed $name ($objects objects)"
done
echo "Done. Open Wazuh dashboard > Explore > Dashboards and search for the dashboard titles."
