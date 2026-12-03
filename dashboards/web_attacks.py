#!/usr/bin/env python3
"""Web attacks blocked by the naxsi WAF on the nginx reverse proxy.

Source: NaxsiLogFile lines of each vhost (naxsi_error.log), read by the Wazuh
agent of the reverse proxy and decoded by nginx-naxsi (Naxsi-Wazuh-Integration,
rules 100200-100208). Fields: data.dstserver (vhost), data.srcip, data.url,
data.naxsi_action (block / drop / learning).
"""
from common import (bars_over_time, cardinality, dashboard, exists, filters, main, markdown, metric,
                    pie, search, t, table, terms, ts)

NAXSI = "rule.groups : naxsi"
DECODED = "rule.groups : naxsi and data.naxsi_action : *"
BLOCKED = "rule.groups : naxsi and data.naxsi_action : (block or drop)"

D_NAXSI = [t("rule.groups", "naxsi")]
D_DECODED = D_NAXSI + [exists("data.naxsi_action")]
D_BLOCKED = D_NAXSI + [ts("data.naxsi_action", ["block", "drop"])]

guide = markdown("waf-guide", "How to read this", """\
Requests **blocked by naxsi** on the reverse proxy, one line per blocked request.

- **Attack class** comes from the naxsi score that tripped (`$SQL`, `$XSS`, `$TRAVERSAL`, `$RFI`).
- **Top sources** are usually scanners; the same IP on several vhosts is a crawler worth banning upstream.
- **Forged log lines** (rule 100208): a client put `&config=` or `&uri=` in its URI or Host header to fake the
  naxsi log fields. The real block is still recorded; the line itself is the signal.
- Blocks never reach `access.log` (naxsi answers from an internal location), so this is the only place to see them.

Click a vhost, an IP or a URL to filter the whole dashboard.
""")

blocks = metric("waf-blocks", "Blocked requests", BLOCKED, dsl=D_BLOCKED)
sources = metric("waf-sources", "Distinct source IPs", BLOCKED,
                 agg=cardinality("data.srcip", "IPs"), dsl=D_BLOCKED + [exists("data.srcip")])
forged = metric("waf-forged", "Forged naxsi log lines", "rule.id : 100208",
                dsl=[t("rule.id", "100208")], red_from=1)

timeline = bars_over_time("waf-timeline", "Blocked requests over time, by vhost", BLOCKED,
                          split=terms("3", "data.dstserver", "group", 12), y_title="Blocked",
                          dsl=D_BLOCKED)

classes = pie("waf-classes", "Attack class", BLOCKED,
              filters("2", "segment", [
                  ("SQL injection", "rule.id : 100203"),
                  ("XSS", "rule.id : 100204"),
                  ("Path traversal", "rule.id : 100205"),
                  ("Remote file inclusion", "rule.id : 100206"),
                  ("Dropped (naxsi DROP)", "rule.id : 100202"),
                  ("Other block", "rule.id : 100201"),
              ]), dsl=D_BLOCKED)

top_ips = table("waf-top-ips", "Top source IPs", BLOCKED,
                [terms("2", "data.srcip", "bucket", 20, "Source IP"),
                 terms("3", "data.dstserver", "bucket", 5, "Vhost")],
                dsl=D_BLOCKED + [exists("data.srcip")], per_page=12)

top_urls = table("waf-top-urls", "Most attacked URLs", BLOCKED,
                 [terms("2", "data.dstserver", "bucket", 10, "Vhost"),
                  terms("3", "data.url", "bucket", 15, "URL")],
                 dsl=D_BLOCKED + [exists("data.url")], per_page=12)

per_log = table("waf-per-log", "All naxsi events per vhost log file (also before decoding)", NAXSI,
                [terms("2", "location", "bucket", 20, "naxsi_error.log"),
                 terms("3", "rule.description", "bucket", 1, "Last description")],
                dsl=D_NAXSI)

latest = search("waf-latest", "Latest blocks", BLOCKED,
                ["data.srcip", "data.dstserver", "data.url", "rule.level", "rule.description"],
                dsl=D_BLOCKED)

layout = [
    (guide, 0, 0, 16, 14), (blocks, 16, 0, 11, 7), (sources, 27, 0, 11, 7), (forged, 38, 0, 10, 7),
    (timeline, 16, 7, 32, 14),
    (classes, 0, 14, 16, 14), (top_ips, 16, 21, 16, 16), (top_urls, 32, 21, 16, 16),
    (per_log, 0, 28, 16, 9),
    (latest, 0, 37, 48, 16),
]

dashboard("web-attacks", "Web attacks (naxsi WAF)",
          "Requests blocked by naxsi on the reverse proxy: by vhost, attack class, source and URL.", layout)

if __name__ == "__main__":
    main()
