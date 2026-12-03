#!/usr/bin/env bash
# Does every panel have data on this server, and does it run without errors?
# For each panel, runs the DSL equivalent of its query over the last N days
# (default 7) plus one aggregation per field it uses, then prints a line per
# panel: OK (data), EMPTY (no data in the window: often fine, e.g. "forged log
# lines" should stay at 0) or ERROR (a shard failed, e.g. a text field).
# Exit code 1 only on ERROR. Run as root on the Wazuh server.
#
#   ./check-panels.sh            all dashboards, last 7 days
#   ./check-panels.sh 30         last 30 days
set -euo pipefail
cd "$(dirname "$0")"

export CERTS=${CERTS:-/etc/wazuh-indexer/certs}
export INDEXER=${INDEXER:-https://127.0.0.1:9200}
export DAYS=${1:-7}

for f in dashboards/*.py; do
    [ "$(basename "$f")" = common.py ] && continue
    printf '%s\n' "$(basename "$f" .py)"
    python3 "$f" --checks
done | python3 tools/check_panels.py
