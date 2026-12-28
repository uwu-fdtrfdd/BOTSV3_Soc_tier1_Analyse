<div align="center">

<h1>🔍 BOTSV3_Soc_tier1_Analyse</h1>

<p><strong>SOC Tier 1 Investigation Lab — Splunk BOTSv3 Triage, SPL Pivoting &amp; Deployment Troubleshooting</strong></p>

<p>
  <img src="https://img.shields.io/badge/Role-SOC%20Tier%201-0F766E?style=flat-square" alt="Role: SOC Tier 1" />
  <img src="https://img.shields.io/badge/Dataset-Splunk%20BOTSv3-1D4ED8?style=flat-square" alt="Dataset: Splunk BOTSv3" />
  <img src="https://img.shields.io/badge/SIEM-Splunk%20Enterprise%209.4.1-65A637?style=flat-square" alt="SIEM: Splunk Enterprise 9.4.1" />
  <img src="https://img.shields.io/badge/Events-1%2C974%2C865-F59E0B?style=flat-square" alt="Events: 1,974,865" />
  <img src="https://img.shields.io/badge/OS-Ubuntu%20%2F%20VMware-E95420?style=flat-square" alt="OS: Ubuntu / VMware" />
</p>

<p>
  <a href="#lab-environment--dataset-verification">Environment</a> ·
  <a href="#5-tier-1-triage-scenarios">Triage Scenarios</a> ·
  <a href="#troubleshooting-log">Troubleshooting</a> ·
  <a href="#screenshots-gallery">Screenshots</a> ·
  <a href="#repo-structure">Repo Structure</a>
</p>

</div>

---

## Overview & Honest Scope

This repository documents a hands-on **SOC Tier 1 analysis** of the public **Splunk BOTSv3** dataset (`froth.ly` fictional enterprise environment) deployed in **Splunk Enterprise 9.4.1** on an Ubuntu VMware virtual machine.

- **Focus:** Practical Tier 1 triage workflows — full-index auditing, baseline vs. anomaly separation, host pivoting, `rex` parsing when CIM fields are missing, and clear documentation of troubleshooting steps.
- **Public dataset note:** All IP addresses, hostnames, and domains shown below belong to Splunk's public **BOTSv3** training dataset (`froth.ly`), **not** a real corporate or personal network.
- **Excluded files:** The large `botsv3_data_set` archive/indexed data, VM disks, packet captures, and local logs are excluded via [`.gitignore`](.gitignore).

---

## Lab Environment & Dataset Verification

A full-history index audit on **All time** confirmed **1,974,865 total events** across **112 index/sourcetype pairs**, led by `botsv3` sourcetypes alongside `main` (`csv`, `30,182` events).

| Parameter | Verified Value |
| :--- | :--- |
| **Platform / SIEM** | Ubuntu (VMware) / Splunk Enterprise 9.4.1 |
| **Primary Index** | `botsv3` (`$SPLUNK_HOME/etc/apps/botsv3_data_set/var/lib/splunk/botsv3/`) |
| **Verification Query** | `\| tstats count where index=* by index, sourcetype \| sort - count` |
| **Total Events (All Time)** | **1,974,865** (112 index/sourcetype combinations) |
| **Top Sourcetypes** | `syslog` (`283,976`), `stream:ip` (`227,872`), `osquery:results` (`219,997`), `stream:dns` (`218,456`), `winhostmon` (`129,679`), `aws:cloudwatchlogs` (`115,145`), `aws:cloudwatchlogs:vpcflow` (`97,448`), `stream:tcp` (`84,031`), `osquery:info` (`83,961`), `cisco:asa` (`80,192`), `wineventlog:security` (`46,469`) |

---

## 5 Tier 1 Triage Scenarios

All exact SPL queries are stored with comments in [`queries.spl`](queries.spl).

| # | Scenario | Sourcetype | Event Count | Verdict |
| :---: | :--- | :--- | :---: | :--- |
| **1** | DNS Baseline & Anomalies | `stream:dns` | `218,456` | Baseline for known SaaS; **Item to Review** for internal EC2/RDS names |
| **2** | Endpoint Telemetry & Shell History | `osquery:results` | `219,997` (`1,449` pivot) | Baseline for monitoring packs; **Item to Review** for shell history & persistence |
| **3** | Windows Security Events | `WinEventLog:Security` | `46,469` (`9,473` pivot) | Baseline for `5156`/`4689`; **Item to Review** for `5157`, `4663`, `4673`, `4625` |
| **4** | Firewall Activity & Inbound Denies | `cisco:asa` | `80,192` | Baseline for NAT teardowns/SSL; **Item to Review** for `106001` inbound denies |
| **5** | AWS VPC Flow Rejects | `aws:cloudwatchlogs:vpcflow` | `2,727` `REJECT` | **Item to Review** (multi-port probing & exposed service verification) |

### Scenario 1 — DNS Baseline & Anomalies (`stream:dns`)

<details>
<summary><strong>SPL Query</strong></summary>

```spl
index=botsv3 sourcetype="stream:dns"
| stats count by query
| sort - count
| head 20
```

</details>

- **Baseline traffic:** `splunk.froth.ly` (`5,684`), Microsoft/Office 365 endpoints (`outlook.office365.com`: `721`, `nexusrules.officeapps.live.com`: `340`, `roaming.officeapps.live.com`: `279`, `odc.officeapps.live.com`: `276`, `login.microsoftonline.com`: `226`), and `ssm.us-west-1.amazonaws.com` (`422`).
- **Items to review:** `polaris.cr7wwvryvz40.us-west-1.rds.amazonaws.com` (`814`), `mars.i-08e52f8b5a034012d.us-west-1.compute.internal` (`307`), and `gacrux.i-0920036c8ca91e501.us-west-1.compute.internal` (`239`).

### Scenario 2 — Endpoint Telemetry & Shell History (`osquery:results`)

<details>
<summary><strong>SPL Queries (Overview + Host Pivot)</strong></summary>

```spl
index=botsv3 sourcetype="osquery:results"
| stats count by name
| sort - count
| head 20
```

```spl
index=botsv3 sourcetype="osquery:results" name="pack_incident-response_shell_history"
| stats count values(host) as hosts by name
| sort - count
```

</details>

- `pack_process-monitoring_proc_events` dominates overall (`214,923` events).
- Pivoting into `pack_incident-response_shell_history` (`1,449` events) correlates directly with **`gacrux.i-0920036c8ca91e501`** (also seen in Scenario 1 DNS) and **`hoth`**.
- Additional packs worth tracking during deeper triage: `largest_process` (`910`), `scheduled_tasks` (`569`), and `pack_fim_file_events` (`406`).

### Scenario 3 — Windows Security Events (`WinEventLog:Security`)

<details>
<summary><strong>SPL Queries (Overview + Host Pivot)</strong></summary>

```spl
index=botsv3 sourcetype="WinEventLog:Security"
| stats count by EventCode
| sort - count
```

```spl
index=botsv3 sourcetype="WinEventLog:Security" EventCode IN (4625,4673,4663,5157)
| stats count values(ComputerName) as hosts by EventCode
| sort - count
```

</details>

- **Top codes overall (61 distinct):** `5156` (`11,501`), `4689` (`7,446`), `4688` (`7,427`), `4673` (`4,122`), `5157` (`4,109`), and `4663` (`1,239`).
- **Pivot (`9,473` events):**
  - `5157` (Windows Filtering Platform blocked connection, `4,109`) centers solely on **`BSTOLL-L.froth.ly`**.
  - `4673` (`4,122`) and `4663` (`1,239`) span multiple `froth.ly` workstations.
  - `4625` (failed logon) is low (**3** events total on **`MKRAEUS-L.froth.ly`** and **`SEPM`**).

### Scenario 4 — Firewall Activity & Inbound Denies (`cisco:asa`)

<details>
<summary><strong>SPL Query (Regex Extraction from <code>_raw</code>)</strong></summary>

```spl
index=botsv3 sourcetype="cisco:asa"
| rex "%ASA-\d+-(?<asa_id>\d+):\s+(?<asa_msg>[^:]+)"
| stats count by asa_id, asa_msg
| sort - count
| head 20
```

</details>

- **Routine traffic:** `305012` dynamic NAT teardowns (`11,189` TCP, `3,432` UDP), `106023` outbound/inside denies (`7,016` UDP, `1,469` TCP), and SSL handshakes (`725001`–`725007`).
- **Item to review:** `106001` inbound TCP denies from **`34.215.24.225:443`** to **`192.168.10.18`** across high ephemeral ports (`11112`, `12970`, `16205`, `17822`, `20022`, `22990`, `24437`, `30091`, `3069`, `33536`, `34214`, `35638`) with `FIN PSH ACK` flags (12 events each).

### Scenario 5 — AWS VPC Flow Rejects (`aws:cloudwatchlogs:vpcflow`)

<details>
<summary><strong>SPL Query (Regex Extraction for Source, Dest &amp; Port)</strong></summary>

```spl
index=botsv3 sourcetype="aws:cloudwatchlogs:vpcflow" REJECT
| rex "(?<src_ip>\d+\.\d+\.\d+\.\d+)\s+(?<dst_ip>\d+\.\d+\.\d+\.\d+)\s+\d+\s+(?<dst_port>\d+)"
| stats count by src_ip, dst_ip, dst_port
| sort - count
| head 20
```

</details>

- **`13.125.33.130` → `172.16.0.178`:** Repeated rejected traffic targeting common amplification/service ports: `11211` Memcached (`119`), `123` NTP (`100`), `161` SNMP (`100`), `17` QOTD (`100`), `19` Chargen (`100`), and `53` DNS (`100`).
- **Additional rejected probes:** Port `5060` (SIP), `81`, `8000`, `8088`, `3389` (RDP), `1433` (MSSQL), and `8890` toward `172.16.0.178`, `172.16.1.239`, and `172.16.0.149`.

---

## Troubleshooting Log

| # | Issue | Cause | Fix Applied |
| :---: | :--- | :--- | :--- |
| **3.1** | Missing `botsv3_data_set` in `/mnt/hgfs` (`cp: cannot stat`) | Archive was not extracted on Windows before sharing, and duplicate Shared Folder entries existed. | Extracted on Windows, cleaned duplicate entries, and remounted with `sudo vmhgfs-fuse .host:/ /mnt/hgfs -o allow_other`. |
| **3.2** | Double-nested app folder in `/opt/splunk/etc/apps/` | App files lived under `botsv3_data_set/botsv3_data_set/`. | Moved contents up one level, removed the duplicate directory, ran `chown -R splunk:splunk`, and restarted Splunk. |
| **3.3** | Index stanza name mismatch | Assumed index name differed from the app folder name. | Verified `default/indexes.conf` (`[botsv3]`) and queried `index=botsv3` on **All time**. |
| **3.4** | Startup warnings in `splunkd.log` | Transient `502` during `webUiStartup`, local-proxy regex warning, and instrumentation int parse error. | Confirmed `splunkd` was running via `splunk status`; non-blocking for local triage. |
| **3.5** | `cisco:asa` Statistics empty | CIM fields (`src_ip`, `dest_port`, `action`) were absent in Statistics. | Parsed `asa_id` and `asa_msg` directly from `_raw` using `rex`. |
| **3.6** | Screenshot transfer errors (`ERR_CONNECTION_REFUSED` & `Errno 98`) | Nothing was listening on port `8000`, and an occupied port raised `Address already in use`. | Staged screenshots in `~/share_imgs`, served via `python3 -m http.server 8011 --bind 0.0.0.0`, then stopped with `Ctrl + C`. |

---

## Screenshots Gallery

| Screenshot | Preview & Summary |
| :--- | :--- |
| **01 — Index Audit (`tstats`)** | <img src="screenshots/01-index-audit-tstats.png" width="520" alt="Index and sourcetype audit" /><br />[`screenshots/01-index-audit-tstats.png`](screenshots/01-index-audit-tstats.png)<br />`1,974,865` total events across `112` index/sourcetype pairs. |
| **02 — DNS Top Queries** | <img src="screenshots/02-dns-top-queries.png" width="520" alt="Top 20 DNS queries" /><br />[`screenshots/02-dns-top-queries.png`](screenshots/02-dns-top-queries.png)<br />`218,456` `stream:dns` events; SaaS baseline + internal EC2/RDS names. |
| **03 — osquery Top Packs** | <img src="screenshots/03-osquery-top-packs.png" width="520" alt="Top 20 osquery packs" /><br />[`screenshots/03-osquery-top-packs.png`](screenshots/03-osquery-top-packs.png)<br />`219,997` `osquery:results` events led by `pack_process-monitoring_proc_events`. |
| **04 — Shell History Pivot** | <img src="screenshots/04-osquery-shell-history-hosts.png" width="520" alt="Shell history pivot by host" /><br />[`screenshots/04-osquery-shell-history-hosts.png`](screenshots/04-osquery-shell-history-hosts.png)<br />`1,449` shell history events on `gacrux.i-0920036c8ca91e501` and `hoth`. |
| **05 — Windows EventCode Overview** | <img src="screenshots/05-wineventlog-top-eventcodes.png" width="520" alt="Windows Security top EventCodes" /><br />[`screenshots/05-wineventlog-top-eventcodes.png`](screenshots/05-wineventlog-top-eventcodes.png)<br />`46,469` events across `61` distinct EventCodes. |
| **06 — Windows EventCode Pivot** | <img src="screenshots/06-wineventlog-pivot-eventcodes.png" width="520" alt="Windows Security EventCode pivot" /><br />[`screenshots/06-wineventlog-pivot-eventcodes.png`](screenshots/06-wineventlog-pivot-eventcodes.png)<br />`9,473` events across `4673`, `5157`, `4663`, and `4625` mapped to hosts. |
| **07 — Cisco ASA (`rex` Summary)** | <img src="screenshots/07-cisco-asa-rex-summary.png" width="520" alt="Cisco ASA rex summary" /><br />[`screenshots/07-cisco-asa-rex-summary.png`](screenshots/07-cisco-asa-rex-summary.png)<br />`80,192` events parsed with `rex`, highlighting `106001` inbound TCP denies. |
| **08 — AWS VPC Flow Rejects** | <img src="screenshots/08-aws-vpcflow-rejects.png" width="520" alt="AWS VPC Flow rejects" /><br />[`screenshots/08-aws-vpcflow-rejects.png`](screenshots/08-aws-vpcflow-rejects.png)<br />`2,727` `REJECT` events showing multi-port probing patterns. |

---

## Repo Structure

```text
BOTSV3_Soc_tier1_Analyse/
├── .gitignore
├── README.md
├── queries.spl
└── screenshots/
    ├── 01-index-audit-tstats.png
    ├── 02-dns-top-queries.png
    ├── 03-osquery-top-packs.png
    ├── 04-osquery-shell-history-hosts.png
    ├── 05-wineventlog-top-eventcodes.png
    ├── 06-wineventlog-pivot-eventcodes.png
    ├── 07-cisco-asa-rex-summary.png
    └── 08-aws-vpcflow-rejects.png
```
