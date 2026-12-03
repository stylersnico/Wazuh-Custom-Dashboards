#!/usr/bin/env python3
"""Is the security stack itself healthy?

Answers "would I know if detection silently stopped?": AV services down or
stale signatures (av-health, Wazuh-Antimalware-Stack rules 100541-100543),
agents disconnected, the manager dropping events, signature updates per host.

Sources: wazuh-alerts-* (agent lifecycle, av-health, ClamAV/Defender update
events), wazuh-statistics-* (analysisd counters, one document every 5 min),
wazuh-monitoring-* (agent status sampled by the Wazuh dashboard).
"""
from common import (MONITORING, STATS, bars_over_time, dashboard, main, markdown, max_of, metric, pie, t,
                    table, terms, ts)

AV_HEALTH = "rule.id : (100541 or 100542 or 100543)"
D_AV_HEALTH = [ts("rule.id", ["100541", "100542", "100543"])]
LIFECYCLE = "rule.id : (502 or 503 or 504 or 505 or 506 or 222)"
D_LIFECYCLE = [ts("rule.id", ["502", "503", "504", "505", "506", "222"])]
UPDATES = "rule.id : (52507 or 62130)"
D_UPDATES = [ts("rule.id", ["52507", "62130"])]

guide = markdown("health-guide", "How to read this", """\
Everything here should be **boring**: zeros on the top row, flat lines below.

- **AV health problems**: a scanner service down, or signatures/rules older than 7 days (checked hourly and weekly on every host).
- **Agents disconnected**: an agent that stops reporting is a host you no longer see.
- **Events dropped**: the manager could not keep up; alerts were lost.
- **Signature updates per host**: a host missing from this table is not updating ClamAV or Defender.

The agent status pie comes from the Wazuh dashboard's own sampling (every 15 min).
""")

av_down = metric("health-av", "AV health problems", AV_HEALTH, dsl=D_AV_HEALTH, red_from=1)
disconnected = metric("health-disc", "Agent disconnections", "rule.id : 504",
                      dsl=[t("rule.id", "504")], red_from=1)
dropped = metric("health-dropped", "Events dropped by the manager", "", index=STATS,
                 agg=max_of("analysisd.events_dropped", "max per 5 min"), dsl=[], red_from=1)
merge = metric("health-merge", "Agents that failed to apply the shared config", "rule.id : 222",
               dsl=[t("rule.id", "222")], red_from=1)

eps = bars_over_time("health-eps", "Events received by the manager (per 5 min)", "", index=STATS,
                     metric_agg={"id": "1", "enabled": True, "type": "sum", "schema": "metric",
                                 "params": {"field": "analysisd.events_received", "customLabel": "events"}},
                     y_title="Events", chart="line", mode="normal", dsl=[])
queue = bars_over_time("health-queue", "Manager event queue usage (%)", "", index=STATS,
                       metric_agg=max_of("analysisd.event_queue_usage", "max %"),
                       y_title="%", chart="line", mode="normal", dsl=[])

av_table = table("health-av-table", "AV health problems per host", AV_HEALTH,
                 [terms("2", "agent.name", "bucket", 15, "Host"),
                  terms("3", "rule.description", "bucket", 3, "Problem")], dsl=D_AV_HEALTH)
lifecycle = table("health-lifecycle", "Agent starts, stops and disconnections", LIFECYCLE,
                  [terms("2", "agent.name", "bucket", 20, "Agent"),
                   terms("3", "rule.description", "bucket", 6, "Event")], dsl=D_LIFECYCLE, per_page=12)
updates = table("health-updates", "Signature updates per host (ClamAV, Defender)", UPDATES,
                [terms("2", "agent.name", "bucket", 20, "Host"),
                 terms("3", "rule.description", "bucket", 2, "Update")], dsl=D_UPDATES, per_page=12)
status = pie("health-status", "Agent status samples", "", terms("2", "status", "segment", 5),
             index=MONITORING, dsl=[])
offline = table("health-offline", "Who was seen disconnected", "status : disconnected",
                [terms("2", "name", "bucket", 20, "Agent")], index=MONITORING,
                dsl=[t("status", "disconnected")])

layout = [
    (guide, 0, 0, 16, 13), (av_down, 16, 0, 8, 7), (disconnected, 24, 0, 8, 7),
    (dropped, 32, 0, 8, 7), (merge, 40, 0, 8, 7),
    (eps, 16, 7, 16, 12), (queue, 32, 7, 16, 12),
    (av_table, 0, 19, 24, 12), (updates, 24, 19, 24, 12),
    (lifecycle, 0, 31, 24, 14), (status, 24, 31, 12, 14), (offline, 36, 31, 12, 14),
]

dashboard("stack-health", "Security stack health",
          "Is detection still running everywhere? AV services, agents, manager queues, signature updates.",
          layout, time_from="now-7d")

if __name__ == "__main__":
    main()
