#!/usr/bin/env python3
"""Who logged in where, and who failed to.

One view for every login source Wazuh decodes: SSH and sudo on Linux/FreeBSD,
Windows logons (Security log), OPNsense web GUI and SSH, Synology DSM. Built on
the standard Wazuh rule groups authentication_success, authentication_failed
and authentication_failures, so it works with the stock ruleset.
"""
from common import (any_of, bars_over_time, cardinality, dashboard, exists, filters, main, markdown,
                    metric, search, t, table, terms)

OK = "rule.groups : authentication_success"
KO = "rule.groups : authentication_failed"
BURST = "rule.groups : authentication_failures"
D_OK = [t("rule.groups", "authentication_success")]
D_KO = [t("rule.groups", "authentication_failed")]
D_BURST = [t("rule.groups", "authentication_failures")]

guide = markdown("auth-guide", "How to read this", """\
- **Failed logons from an unknown source** are the first thing to check: filter on a source IP, then look at which
  hosts and accounts it tried.
- **Brute-force bursts** are Wazuh's frequency rules (several failures from one source in a short time).
- **SSH logins** and **Windows network logons** list where admin sessions came from; a new source IP is worth a look.
- **Privilege escalation** shows sudo/su use per host and account.

Service accounts that log on every minute (monitoring agents, backup jobs) are tuned out at the rule level,
so what remains here is meant to be read by a human.
""")

ok_n = metric("auth-ok", "Successful logons", OK, dsl=D_OK)
ko_n = metric("auth-ko", "Failed logons", KO, dsl=D_KO, red_from=1)
burst_n = metric("auth-burst", "Brute-force bursts", BURST, dsl=D_BURST, red_from=1)
ko_src = metric("auth-ko-src", "Sources of failed logons", KO,
                agg=cardinality("data.srcip", "source IPs"), dsl=D_KO + [exists("data.srcip")])

timeline = bars_over_time("auth-timeline", "Logons over time", f"{OK} or {KO}",
                          split=filters("3", "group", [("Success", OK), ("Failure", KO)]),
                          y_title="Logons", dsl=[any_of(*D_OK, *D_KO)])

failed_unix = table("auth-ko-unix", "Failed logons: SSH, network devices", f"{KO} and data.srcip : *",
                    [terms("2", "data.srcip", "bucket", 15, "Source IP"),
                     terms("3", "agent.name", "bucket", 5, "Host"),
                     terms("4", "data.dstuser", "bucket", 5, "Account")],
                    dsl=D_KO + [exists("data.srcip")], per_page=12)
failed_win = table("auth-ko-win", "Failed logons: Windows", f"{KO} and data.win.eventdata.targetUserName : *",
                   [terms("2", "agent.name", "bucket", 10, "Host"),
                    terms("3", "data.win.eventdata.targetUserName", "bucket", 10, "Account"),
                    terms("4", "data.win.eventdata.ipAddress", "bucket", 5, "Source IP")],
                   dsl=D_KO + [exists("data.win.eventdata.targetUserName")], per_page=12)

ssh = table("auth-ssh", "SSH logins", f"{OK} and rule.groups : sshd",
            [terms("2", "agent.name", "bucket", 15, "Host"),
             terms("3", "data.srcip", "bucket", 10, "From"),
             terms("4", "data.dstuser", "bucket", 5, "Account")],
            dsl=D_OK + [t("rule.groups", "sshd")], per_page=12)
win_remote = table("auth-win-remote", "Windows network logons (type 3 / 10)",
                   f"{OK} and data.win.eventdata.logonType : (3 or 10)",
                   [terms("2", "agent.name", "bucket", 10, "Host"),
                    terms("3", "data.win.eventdata.ipAddress", "bucket", 10, "From"),
                    terms("4", "data.win.eventdata.targetUserName", "bucket", 5, "Account")],
                   dsl=D_OK + [{"terms": {"data.win.eventdata.logonType": ["3", "10"]}}], per_page=12)
sudo = table("auth-sudo", "Privilege escalation (sudo, su)", "rule.groups : sudo or rule.groups : su",
             [terms("2", "agent.name", "bucket", 15, "Host"),
              terms("3", "data.srcuser", "bucket", 10, "By"),
              terms("4", "data.dstuser", "bucket", 5, "As")],
             dsl=[any_of(t("rule.groups", "sudo"), t("rule.groups", "su"))], per_page=12)

failures = search("auth-ko-list", "Failed logons, one per line", f"{KO} or {BURST}",
                  ["agent.name", "data.srcip", "data.dstuser", "data.win.eventdata.targetUserName",
                   "rule.description"], dsl=[any_of(*D_KO, *D_BURST)])

layout = [
    (guide, 0, 0, 16, 13), (ok_n, 16, 0, 8, 7), (ko_n, 24, 0, 8, 7), (burst_n, 32, 0, 8, 7),
    (ko_src, 40, 0, 8, 7),
    (timeline, 16, 7, 32, 12),
    (failed_unix, 0, 19, 24, 14), (failed_win, 24, 19, 24, 14),
    (ssh, 0, 33, 16, 14), (win_remote, 16, 33, 16, 14), (sudo, 32, 33, 16, 14),
    (failures, 0, 47, 48, 16),
]

dashboard("authentication", "Authentication",
          "Who logged in where, who failed to, and who became root: SSH, sudo, Windows, network devices.",
          layout)

if __name__ == "__main__":
    main()
