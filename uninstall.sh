#!/usr/bin/env bash
# Remove the wcd-* saved objects, and only them: the IDs come from the
# generators themselves, so Wazuh's dashboards and yours are never touched.
# Run as root on the Wazuh server. Objects already gone are fine.
set -euo pipefail
cd "$(dirname "$0")"

CERTS=${CERTS:-/etc/wazuh-indexer/certs}
INDEXER=${INDEXER:-https://127.0.0.1:9200}

body=$(mktemp)
trap 'rm -f "$body"' EXIT

for f in dashboards/*.py; do
    [ "$(basename "$f")" = common.py ] && continue
    python3 "$f" --ids
done | grep '^[a-z-]*:wcd-' | while read -r oid; do
    printf '{"delete":{"_id":"%s"}}\n' "$oid"
done > "$body"

if [ ! -s "$body" ]; then
    echo "nothing to remove"
    exit 0
fi

resp=$(curl -sS --fail-with-body --cert "$CERTS/admin.pem" --key "$CERTS/admin-key.pem" \
            --cacert "$CERTS/root-ca.pem" -H 'Content-Type: application/x-ndjson' \
            -X POST "$INDEXER/.kibana/_bulk?refresh=true" --data-binary @"$body")
printf '%s' "$resp" | python3 -c '
import json, sys
items = [i["delete"] for i in json.load(sys.stdin)["items"]]
done = sum(1 for i in items if i.get("result") == "deleted")
gone = sum(1 for i in items if i.get("result") == "not_found")
bad = [i for i in items if "error" in i]
for i in bad:
    print("error:", i["_id"], i["error"].get("reason"), file=sys.stderr)
print(f"removed {done} objects ({gone} were already gone)")
sys.exit(1 if bad else 0)'
