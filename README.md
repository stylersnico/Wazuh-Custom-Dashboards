# Wazuh Custom Dashboards

> **Experimental, work in progress.** Built and tested on one Wazuh 4.14 all-in-one server. Panels, IDs and layouts may change.

Three Wazuh dashboards that answer the questions the stock ones don't: **what did my WAF block, is my detection stack still alive, and who logged in where.** Each one is a small Python generator; `install.sh` loads them into the Wazuh dashboard and `check-panels.sh` proves every panel has data before you open it.

This is what runs on my personal infra: a FreeBSD nginx + naxsi reverse proxy, Debian 12/13 and FreeBSD hosts with ClamAV/YARA/Falco, Windows Server 2025 with Defender/Sysmon, OPNsense, all reporting to one Wazuh manager. The values in this repo (vhosts, IPs, agent names) are the real ones on purpose, as a worked example: see [Adapt to your setup](#adapt-to-your-setup).

## Related repositories

| Repo | What it feeds here |
|---|---|
| [Naxsi-Wazuh-Integration](https://github.com/stylersnico/Naxsi-Wazuh-Integration) | naxsi blocks decoded into `data.dstserver`, `data.srcip`, `data.url`, `data.naxsi_action`: the whole *Web attacks* dashboard |
| [Custom-Naxsi-Crowdsec-Configs](https://github.com/stylersnico/Custom-Naxsi-Crowdsec-Configs) | the reverse proxy that writes the naxsi logs |
| [Wazuh-Antimalware-Stack](https://github.com/stylersnico/Wazuh-Antimalware-Stack) | the `av-health` checks (rules 100541-100543) and ClamAV update events in *Security stack health* |
| [OPNsense-Wazuh-Integration](https://github.com/stylersnico/OPNsense-Wazuh-Integration) | OPNsense web GUI and SSH logins in *Authentication* |

Every repo is optional. A dashboard whose source is missing simply shows empty panels; nothing breaks.

## How it works

```mermaid
flowchart LR
    subgraph SRC["Sources"]
        N["nginx + naxsi<br/>naxsi_error.log"]
        L["Linux / FreeBSD<br/>auth, sudo, av-health"]
        W["Windows<br/>Security log, Defender"]
        O["OPNsense<br/>syslog"]
    end
    subgraph WZ["Wazuh manager"]
        A["agents / syslog"] --> D["decoders + rules"]
        D --> ST["analysisd statistics"]
    end
    subgraph IDX["Wazuh indexer"]
        I1["wazuh-alerts-*"]
        I2["wazuh-statistics-*"]
        I3["wazuh-monitoring-*"]
    end
    subgraph DB["Wazuh dashboard"]
        G1["Web attacks"]
        G2["Security stack health"]
        G3["Authentication"]
    end
    N --> A
    L --> A
    W --> A
    O --> A
    D --> I1
    ST --> I2
    I1 --> G1
    I1 --> G2
    I2 --> G2
    I3 --> G2
    I1 --> G3
```

Each `dashboards/<name>.py` prints OpenSearch saved objects (visualizations, saved searches, one dashboard) as a `_bulk` body. `install.sh` posts it to the `.kibana` index with the indexer's admin client certificate, the same way Wazuh's own tooling does. All object IDs start with **`wcd-`**: a re-run overwrites them in place, and `uninstall.sh` removes exactly those IDs and nothing else.

Every panel is declared twice in the generator: the KQL query the dashboard runs, and an equivalent DSL filter that `check-panels.sh` runs against the indexer. A panel that aggregates on a text field (the classic *"2 of 30 shards failed"*) shows up there as `ERROR` before anyone opens the dashboard.

## The dashboards

### Web attacks (naxsi WAF) — `wcd-web-attacks`

Requests blocked by naxsi on the reverse proxy, by vhost, attack class, source and URL. naxsi answers blocked requests from an internal location, so **they never reach `access.log`**: the naxsi log is the only place they exist.

*Example from this infra:* over one week, 89 blocked requests: 41 on `gitea.nicolas-simond.ch`, 38 on `www.abyssproject.net`, the rest on `umami` and the main site. 78 of them tripped the SQL injection score, 4 were path traversal (`/user/login?redirect_to=` on Gitea) and 3 remote file inclusion. One scanner IP alone accounted for 36.

| Panel | Question it answers |
|---|---|
| Blocked requests / Distinct source IPs | How busy were the scanners this week? |
| Forged naxsi log lines | Did someone put `&config=` or `&uri=` in a URI or Host header to fake the log fields? (should stay at 0) |
| Blocked requests over time, by vhost | Which site is being hammered, and since when? |
| Attack class | SQL injection, XSS, path traversal, RFI or naxsi DROP? |
| Top source IPs | Who are the scanners, and do they hit several vhosts? |
| Most attacked URLs | Which endpoints attract the probes (and might deserve a tighter whitelist)? |
| All naxsi events per vhost log file | Raw volume per vhost, including lines from before the naxsi decoder was fixed |
| Latest blocks | The last blocked requests, one per line, to drill down |

### Security stack health — `wcd-stack-health`

Would you notice if detection silently stopped? AV services down or with stale signatures, agents disconnected, the manager dropping events, hosts that stopped updating ClamAV or Defender.

*Example from this infra:* a quiet week reads 0 AV health problems, 0 agent disconnections and 0 events dropped, with ClamAV updates from all six Linux hosts and Defender updates from both Windows servers. The one non-zero tile: 46 *failed to apply the shared config* on the two Windows agents, all in one burst after a shared `agent.conf` push, worth checking that the next push went through.

| Panel | Question it answers |
|---|---|
| AV health problems | Is a scanner service down, or are signatures/rules older than 7 days, anywhere? |
| Agent disconnections | Did a host stop reporting? |
| Events dropped by the manager | Did the manager lose events under load? (should stay at 0) |
| Agents that failed to apply the shared config | Did a shared `agent.conf` push break on an agent? |
| Events received / Event queue usage | Is the manager's load normal, or is something flooding it? |
| AV health problems per host | Which host, which problem? |
| Signature updates per host | Is every host still pulling ClamAV/Defender updates? A missing host is the finding. |
| Agent starts, stops and disconnections | Restarts after updates, or a host flapping? |
| Agent status samples / Who was seen disconnected | How much of the week was each agent offline? |

### Authentication — `wcd-authentication`

Who logged in where, who failed to, and who became root. Built only on Wazuh's standard rule groups (`authentication_success`, `authentication_failed`, `authentication_failures`), so it works with the stock ruleset.

*Example from this infra:* one week shows 47 Windows logon failures on `HYPERVISOR` (`HYPERVISOR\administrator` and a test account) and 5 brute-force bursts from them, while most SSH logins come from the Ansible controller (`192.168.1.13`). The Checkmk agent's sudo calls, every minute on the reverse proxy, are tuned out at rule level, so what is left is mostly human activity.

| Panel | Question it answers |
|---|---|
| Successful logons / Failed logons / Brute-force bursts | Was this a normal week? |
| Sources of failed logons | How many different sources tried and failed? |
| Logons over time | When did failures happen, and do they line up with anything? |
| Failed logons: SSH, network devices | Which IP tried which account on which host? |
| Failed logons: Windows | Which Windows account failed, from where? |
| SSH logins | Where did admin sessions come from? A new source IP is worth a look. |
| Windows network logons (type 3 / 10) | Which machines connect to which Windows host, as whom? |
| Privilege escalation (sudo, su) | Who became root (or another account), on which host? |
| Failed logons, one per line | The raw list to drill into. |

## Requirements

- Wazuh **4.14** all-in-one (manager, indexer and dashboard on one server). Other 4.x versions should work but are untested.
- Run on the Wazuh server, as root: the scripts read the indexer admin certificate in `/etc/wazuh-indexer/certs` (override with `CERTS=` and `INDEXER=`).
- `python3` and `curl`, both already there on a Wazuh server.
- The data sources of each dashboard (see [Related repositories](#related-repositories)). Without them the matching panels are just empty.

## Install

```bash
git clone https://github.com/stylersnico/Wazuh-Custom-Dashboards.git && cd Wazuh-Custom-Dashboards
./check-panels.sh     # does every panel have data here? (OK / EMPTY / ERROR)
./install.sh          # or ./install.sh web_attacks to install only one
```

Then *Wazuh dashboard > Explore > Dashboards* and search for **Web attacks**, **Security stack health** or **Authentication**. Each dashboard opens on the last 7 days and refreshes every 5 minutes.

To update: `git pull && ./install.sh`. The IDs are fixed, so the objects are overwritten in place. Edit the generators, not the UI: a UI edit is lost at the next install.

## Remove

```bash
./uninstall.sh
```

It deletes the `wcd-*` objects listed by the generators, and only those. Wazuh's dashboards, index patterns and your own work are left alone.

## Adapt to your setup

Nothing in the generators is tied to a host name, so they work as they are on any Wazuh 4.14. What is specific to this infra:

| Where | Value here | Change it if |
|---|---|---|
| README examples | vhosts `gitea.nicolas-simond.ch`, `www.abyssproject.net`, Windows hosts `HYPERVISOR` / `BACKUP`, Ansible controller `192.168.1.13` | always: they are examples |
| `web_attacks.py` | naxsi rule IDs 100201-100208 (Naxsi-Wazuh-Integration) | your naxsi rules use other IDs |
| `stack_health.py` | av-health rule IDs 100541-100543 (Wazuh-Antimalware-Stack), ClamAV update 52507, Defender update 62130 | you use another AV health check |
| `common.py` | index patterns `wazuh-alerts-*`, `wazuh-statistics-*`, `wazuh-monitoring-*` | you renamed Wazuh's index patterns |
| `install.sh`, `check-panels.sh` | indexer at `https://127.0.0.1:9200`, certs in `/etc/wazuh-indexer/certs` | distributed setup: set `INDEXER=` and `CERTS=` |

## Known limitations

- **Single node, Wazuh 4.14 only tested.** The saved object format follows OpenSearch Dashboards 2.19 (Wazuh 4.14). Older dashboards may need the `migrationVersion` values adjusted.
- **Field names come from the decoders.** If your naxsi decoder names fields differently (`data.server` instead of `data.dstserver`…), the *Web attacks* panels stay empty: fix the field names in `web_attacks.py`.
- **"Agent status samples"** reads `wazuh-monitoring-*`, filled by the Wazuh dashboard itself every 15 minutes, and only while the dashboard runs.
- **Brute-force bursts** depend on Wazuh's frequency rules: tuning them changes this number.
- **No screenshots yet** (see below).
- The generators overwrite objects in place: changes made in the UI to a `wcd-*` object are lost at the next `install.sh`.

## Screenshots

To be taken on a 7-day window, browser at 1920×1080, then saved as `docs/<dashboard>.webp`:

- `docs/web-attacks.webp`: *Web attacks (naxsi WAF)*
- `docs/stack-health.webp`: *Security stack health*
- `docs/authentication.webp`: *Authentication*

## Layout

```
dashboards/common.py          saved-object builders shared by every dashboard
dashboards/web_attacks.py     Web attacks (naxsi WAF)
dashboards/stack_health.py    Security stack health
dashboards/authentication.py  Authentication
tools/check_panels.py         runs each panel's DSL equivalent against the indexer
install.sh / uninstall.sh / check-panels.sh
```

## License

GPL-3.0, see [LICENSE](LICENSE).
