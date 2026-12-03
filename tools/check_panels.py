#!/usr/bin/env python3
"""Run the DSL equivalent of every panel against the local indexer.

Reads, on stdin, pairs of lines written by check-panels.sh: a dashboard name,
then the JSON list printed by `dashboards/<name>.py --checks`. For each panel:
a count over the last DAYS days, plus a one-bucket terms aggregation per field
the panel aggregates on (a text field there fails the shards, which is what
shows up as "N of M shards failed" in the dashboard).
"""
import json
import os
import ssl
import sys
import urllib.request

CERTS = os.environ.get("CERTS", "/etc/wazuh-indexer/certs")
BASE = os.environ.get("INDEXER", "https://127.0.0.1:9200")
DAYS = os.environ.get("DAYS", "7")

ctx = ssl.create_default_context(cafile=f"{CERTS}/root-ca.pem")
ctx.load_cert_chain(f"{CERTS}/admin.pem", f"{CERTS}/admin-key.pem")


def run(index, body):
    req = urllib.request.Request(f"{BASE}/{index}/_search", data=json.dumps(body).encode(),
                                 headers={"Content-Type": "application/json"})
    return json.load(urllib.request.urlopen(req, context=ctx, timeout=120))


def main():
    errors = 0
    lines = sys.stdin.read().splitlines()
    for name, checks in zip(lines[0::2], lines[1::2]):
        print(f"== {name}")
        for c in json.loads(checks):
            flt = [{"range": {"timestamp": {"gte": f"now-{DAYS}d"}}}] + c["filter"]
            body = {"size": 0, "track_total_hits": True, "query": {"bool": {"filter": flt}},
                    "aggs": {f"f{i}": {"terms": {"field": f, "size": 1}} for i, f in enumerate(c["fields"])}}
            try:
                r = run(c["index"], body)
            except Exception as e:  # noqa: BLE001 - report and go on with the next panel
                errors += 1
                print(f"   ERROR {c['title']}: {e}")
                continue
            shards = r.get("_shards", {})
            if shards.get("failed"):
                errors += 1
                reason = shards.get("failures", [{}])[0].get("reason", {}).get("reason", "")
                print(f"   ERROR {c['title']}: {shards['failed']} shard(s) failed: {reason[:120]}")
            elif r["hits"]["total"]["value"]:
                print(f"   OK    {c['title']}: {r['hits']['total']['value']} documents")
            else:
                print(f"   EMPTY {c['title']}: no data in the last {DAYS} days")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
