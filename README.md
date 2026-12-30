<div align="center">

<h1>🔍 BOTSV3_Soc_tier1_Analyse</h1>

<p><strong>SOC Tier 1 Investigation Lab — Splunk BOTSv3 Discovery Lenses, IOC Triage &amp; Troubleshooting</strong></p>

<p>
  <img src="https://img.shields.io/badge/Role-SOC%20Tier%201-0F766E?style=flat-square" alt="Role: SOC Tier 1" />
  <img src="https://img.shields.io/badge/Dataset-Splunk%20BOTSv3-1D4ED8?style=flat-square" alt="Dataset: Splunk BOTSv3" />
  <img src="https://img.shields.io/badge/SIEM-Splunk%20Enterprise%209.4.1-65A637?style=flat-square" alt="SIEM: Splunk Enterprise 9.4.1" />
  <img src="https://img.shields.io/badge/Lenses-10%20Discovery%20Questions-0284C7?style=flat-square" alt="Lenses: 10 Discovery Questions" />
  <img src="https://img.shields.io/badge/Events-1%2C974%2C865-F59E0B?style=flat-square" alt="Events: 1,974,865" />
  <img src="https://img.shields.io/badge/OS-Ubuntu%20%2F%20VMware-E95420?style=flat-square" alt="OS: Ubuntu / VMware" />
</p>

<p>
  <a href="#lab-environment--initial-index-check">Environment</a> ·
  <a href="#phase-1--discovery-lenses-10-starting-questions">Phase 1: Discovery Lenses</a> ·
  <a href="#phase-2--case-notes--threat-intelligence-tier-1">Phase 2: TI &amp; Case Notes</a> ·
  <a href="TROUBLESHOOTING.md">Troubleshooting</a> ·
  <a href="#repo-structure">Repo Structure</a>
</p>

</div>

---

## Overview & Honest Scope

A hands-on **SOC Tier 1 home-lab repository** using **Splunk Enterprise 9.4.1 (Ubuntu VMware)** with the public **Splunk BOTSv3** dataset (`froth.ly` fictional enterprise environment). The goal is to practice log reading, pivot thinking, and basic Threat Intelligence (IOC verification) — starting from an honest Tier 1 baseline rather than treating discovery queries as 10 separate attacks.

- **Phase 1 — Discovery Lenses:** Initial SPL queries used to map what data exists in `botsv3` (`1,974,865` events across `botsv3` + `main` on **All time**).
- **Phase 2 — Case Notes & Threat Intelligence:** Turning notable strings, hosts, and IPs into structured checks (`Pending` until verified).
- **Troubleshooting:** Real setup, mounting, Splunk parsing, and transfer issues documented in [`TROUBLESHOOTING.md`](TROUBLESHOOTING.md).
- **Public dataset note:** All IP addresses, hostnames, and domains below belong to Splunk's public **BOTSv3** training dataset (`froth.ly`), **not** a real corporate or personal network.
- **Excluded files:** The large `botsv3_data_set` archive/indexed data, VM disks, packet captures, and local logs are excluded via [`.gitignore`](.gitignore).

---

## Lab Environment & Initial Index Check

A full-history index audit on **All time** confirmed **1,974,865 total events** across **112 index/sourcetype pairs**, led by `botsv3` sourcetypes alongside `main` (`csv`, `30,182` events).

| Parameter | Verified Value |
| :--- | :--- |
| **Platform / SIEM** | Ubuntu (VMware) / Splunk Enterprise 9.4.1 |
| **Primary Index** | `botsv3` (`$SPLUNK_HOME/etc/apps/botsv3_data_set/var/lib/splunk/botsv3/`) |
| **Verification Query** | `\| tstats count where index=* by index, sourcetype \| sort - count` |
| **Total Events (All Time)** | **1,974,865** (112 index/sourcetype combinations) |
| **Top Sourcetypes** | `syslog` (`283,976`), `stream:ip` (`227,872`), `osquery:results` (`219,997`), `stream:dns` (`218,456`), `winhostmon` (`129,679`), `aws:cloudwatchlogs` (`115,145`), `aws:cloudwatchlogs:vpcflow` (`97,448`), `stream:tcp` (`84,031`), `osquery:info` (`83,961`), `cisco:asa` (`80,192`), `wineventlog:security` (`46,469`), `stream:mysql` (`42,541`), `aws:rds:audit` (`35,192`), `stream:http` (`24,191`), `aws:cloudtrail` (`6,571`) |

```spl
| tstats count where index=* by index, sourcetype | sort - count
```

![01 — Full-History Index and Sourcetype Audit](screenshots/01-index-audit-tstats.png)
*[`screenshots/01-index-audit-tstats.png`](screenshots/01-index-audit-tstats.png) — 1,974,865 total events across 112 index/sourcetype pairs.*

---

## Phase 1 — Discovery Lenses (10 Starting Questions)

All captured SPL queries are stored verbatim in [`queries.spl`](queries.spl).

| # | Lens | Sourcetype(s) | Event Count | Status |
| :---: | :--- | :--- | :---: | :--- |
| **1** | [DNS Baseline & Anomalies](#1-dns-streamdns) | `stream:dns` | `218,456` | Captured |
| **2** | [Endpoint Telemetry & Shell History](#2-endpoint-telemetry-osqueryresults) | `osquery:results` | `219,997` (`1,449` pivot) | Captured |
| **3** | [Windows Security Events](#3-windows-security-wineventlogsecurity) | `WinEventLog:Security` | `46,469` (`9,473` pivot) | Captured |
| **4** | [Firewall Activity & Inbound Denies](#4-firewall-ciscoasa) | `cisco:asa` | `80,192` | Captured |
| **5** | [AWS VPC Flow Rejects](#5-cloud-network-awscloudwatchlogsvpcflow) | `aws:cloudwatchlogs:vpcflow` | `2,727` `REJECT` | Captured |
| **6** | [HTTP Traffic & Status Codes](#6-web-streamhttp) | `stream:http` | `24,191` | Captured |
| **7** | [AWS CloudTrail API Activity](#7-cloud-audit-awscloudtrail) | `aws:cloudtrail` | `6,571` | Captured |
| **8** | [Host Correlation (`gacrux*` & `BSTOLL-L*`)](#8-host-correlation-gacrux--bstoll-l) | All `botsv3` sourcetypes | `114,023` | Captured |
| **9** | [Databases (`stream:mysql` / `aws:rds:audit`)](#9-databases-streammysql--awsrdsaudit) | `stream:mysql`, `aws:rds:audit` | `77,733` (`0` stats rows) | Schema check needed |
| **10** | [Sysmon / Targeted Pivots](#10-sysmon--targeted-pivots-planned) | `XmlWinEventLog:Microsoft-Windows-Sysmon/Operational` | — | Planned deep-dive |

---

### 1. DNS (`stream:dns`)

```spl
index=botsv3 sourcetype="stream:dns"
| stats count by query
| sort - count
| head 20
```

![02 — Top 20 DNS Queries](screenshots/02-dns-top-queries.png)
*[`screenshots/02-dns-top-queries.png`](screenshots/02-dns-top-queries.png) — 218,456 `stream:dns` events (All time).*

- **Baseline:** `splunk.froth.ly` (`5,684`), Microsoft/Office 365 endpoints (`outlook.office365.com`: `721`, `nexusrules.officeapps.live.com`: `340`, `roaming.officeapps.live.com`: `279`, `odc.officeapps.live.com`: `276`, `login.microsoftonline.com`: `226`), and `ssm.us-west-1.amazonaws.com` (`422`).
- **Notable names to review:** `polaris.cr7wwvryvz40.us-west-1.rds.amazonaws.com` (`814`), `mars.i-08e52f8b5a034012d.us-west-1.compute.internal` (`307`), and `gacrux.i-0920036c8ca91e501.us-west-1.compute.internal` (`239`).

---

### 2. Endpoint Telemetry (`osquery:results`)

#### 2a. Top 20 Query Packs Overview

```spl
index=botsv3 sourcetype="osquery:results"
| stats count by name
| sort - count
| head 20
```

![03 — Top 20 osquery Packs](screenshots/03-osquery-top-packs.png)
*[`screenshots/03-osquery-top-packs.png`](screenshots/03-osquery-top-packs.png) — 219,997 `osquery:results` events led by `pack_process-monitoring_proc_events` (214,923).*

#### 2b. Shell History Pivot by Host

```spl
index=botsv3 sourcetype="osquery:results" name="pack_incident-response_shell_history"
| stats count values(host) as hosts by name
| sort - count
```

![04 — Shell History Pivot by Host](screenshots/04-osquery-shell-history-hosts.png)
*[`screenshots/04-osquery-shell-history-hosts.png`](screenshots/04-osquery-shell-history-hosts.png) — 1,449 shell history events across `gacrux.i-0920036c8ca91e501` and `hoth`.*

- Other packs worth pivoting later: `largest_process` (`910`), `scheduled_tasks` (`569`), and `pack_fim_file_events` (`406`).

---

### 3. Windows Security (`WinEventLog:Security`)

#### 3a. EventCode Volume Overview

```spl
index=botsv3 sourcetype="WinEventLog:Security"
| stats count by EventCode
| sort - count
```

![05 — Windows Security Top EventCodes](screenshots/05-wineventlog-top-eventcodes.png)
*[`screenshots/05-wineventlog-top-eventcodes.png`](screenshots/05-wineventlog-top-eventcodes.png) — 46,469 events across 61 distinct EventCodes.*

#### 3b. Priority EventCode Pivot by Host

```spl
index=botsv3 sourcetype="WinEventLog:Security" EventCode IN (4625,4673,4663,5157)
| stats count values(ComputerName) as hosts by EventCode
| sort - count
```

![06 — Windows Security EventCode Pivot by Host](screenshots/06-wineventlog-pivot-eventcodes.png)
*[`screenshots/06-wineventlog-pivot-eventcodes.png`](screenshots/06-wineventlog-pivot-eventcodes.png) — 9,473 events across `4673`, `5157`, `4663`, and `4625` mapped to hosts.*

- **Top codes overall (61 distinct):** `5156` (`11,501`), `4689` (`7,446`), `4688` (`7,427`), `4673` (`4,122`), `5157` (`4,109`), and `4663` (`1,239`).
- **Pivot highlights:** `5157` (`4,109`) centers solely on **`BSTOLL-L.froth.ly`**; `4625` is low (**3** events total on **`MKRAEUS-L.froth.ly`** and **`SEPM`**).

---

### 4. Firewall (`cisco:asa`)

```spl
index=botsv3 sourcetype="cisco:asa"
| rex "%ASA-\d+-(?<asa_id>\d+):\s+(?<asa_msg>[^:]+)"
| stats count by asa_id, asa_msg
| sort - count
| head 20
```

![07 — Cisco ASA rex Summary](screenshots/07-cisco-asa-rex-summary.png)
*[`screenshots/07-cisco-asa-rex-summary.png`](screenshots/07-cisco-asa-rex-summary.png) — 80,192 events parsed directly from `_raw` using `rex`.*

- **Routine:** `305012` NAT teardowns (`11,189` TCP, `3,432` UDP), `106023` denies (`7,016` UDP, `1,469` TCP), SSL handshakes (`725001`–`725007`).
- **Notable:** `106001` inbound TCP denies from **`34.215.24.225:443`** to **`192.168.10.18`** across high ephemeral ports with `FIN PSH ACK` flags (12 events each).

---

### 5. Cloud Network (`aws:cloudwatchlogs:vpcflow`)

```spl
index=botsv3 sourcetype="aws:cloudwatchlogs:vpcflow" REJECT
| rex "(?<src_ip>\d+\.\d+\.\d+\.\d+)\s+(?<dst_ip>\d+\.\d+\.\d+\.\d+)\s+\d+\s+(?<dst_port>\d+)"
| stats count by src_ip, dst_ip, dst_port
| sort - count
| head 20
```

![08 — AWS VPC Flow Rejects](screenshots/08-aws-vpcflow-rejects.png)
*[`screenshots/08-aws-vpcflow-rejects.png`](screenshots/08-aws-vpcflow-rejects.png) — 2,727 `REJECT` events showing multi-port probing patterns.*

- **`13.125.33.130` → `172.16.0.178`:** Rejected traffic across `11211` (`119`), `123` (`100`), `161` (`100`), `17` (`100`), `19` (`100`), and `53` (`100`).
- **Additional rejected probes:** Ports `5060`, `81`, `8000`, `8088`, `3389`, `1433`, and `8890` toward `172.16.0.178`, `172.16.1.239`, and `172.16.0.149`.

---

### 6. Web (`stream:http`)

```spl
index=botsv3 sourcetype="stream:http"
| stats count values(status) as statuses by site
| sort - count
| head 20
```

![09 — HTTP Top Sites and Status Codes](screenshots/09-http-top-sites.png)
*[`screenshots/09-http-top-sites.png`](screenshots/09-http-top-sites.png) — 24,191 `stream:http` events (All time).*

- **Baseline:** `www.brewertalk.com` (`4,751`), OCSP checks (`ocsp.digicert.com`: `534`, `ocsp.comodoca.com`: `146`, `ocsp.godaddy.com`: `135`), Microsoft delivery/weather endpoints.
- **Notable:** **`169.254.169.254`** (`1,115`, statuses `200, 301` — AWS IMDS), **`34.227.100.38:80`** (`196`, statuses `404, 503`), and internal IP web traffic.

---

### 7. Cloud Audit (`aws:cloudtrail`)

```spl
index=botsv3 sourcetype="aws:cloudtrail"
| stats count by eventSource, eventName, userIdentity.type
| sort - count
| head 20
```

![10 — AWS CloudTrail Top API Calls](screenshots/10-aws-cloudtrail-api.png)
*[`screenshots/10-aws-cloudtrail-api.png`](screenshots/10-aws-cloudtrail-api.png) — 6,571 `aws:cloudtrail` events (All time).*

- **Baseline / polling:** `config.amazonaws.com` (`DescribeConfigRuleEvaluationStatus`: `1,798`) and `inspector.amazonaws.com` (`ListAssessmentRuns`: `124`, `ListFindings`: `124`).
- **Notable:** `RunInstances` (`576`, `IAMUser`), `GetCallerIdentity` (`304`, `IAMUser`), `Decrypt` (`247`, `AssumedRole`), `ListAccessKeys` (`59`, `IAMUser`), and S3 config calls.

---

### 8. Host Correlation (`gacrux*` & `BSTOLL-L*`)

```spl
index=botsv3 ("gacrux*" OR "BSTOLL-L*")
| stats count by index, sourcetype, host
| sort - count
```

![11 — Cross-Sourcetype Host Pivot](screenshots/11-host-pivot-gacrux-bstoll.png)
*[`screenshots/11-host-pivot-gacrux-bstoll.png`](screenshots/11-host-pivot-gacrux-bstoll.png) — 114,023 events across 29 index/sourcetype/host rows.*

- **Four `gacrux` EC2 hosts:** `gacrux.i-0920036c8ca91e501` (`47,098` osquery + `1,556` DNS), `i-06fea586f3d3c8ce8` (`12,056` + `424`), `i-09cbc261e84259b54` (`12,047` + `404`), and `i-0cc93bade2b3cba63` (`8,332` + `308`).
- **`BSTOLL-L` footprint:** `WinEventLog:Security` (`23,812`), `WinHostMon` (`4,959`), `Sysmon/Operational` (`1,048`), `osquery:results` (`273`), `AppLocker` (`187` + `152`), `Application` (`158`), `stream:dns` (`147`), `System` (`118`), and `stream:dhcp` (`17`).

---

### 9. Databases (`stream:mysql` / `aws:rds:audit`)

```spl
index=botsv3 sourcetype IN ("stream:mysql","aws:rds:audit")
| stats count by sourcetype, user, src_ip
| sort - count
| head 20
```

![12 — MySQL and RDS Audit Events](screenshots/12-mysql-rds-audit-events.jpg)
*[`screenshots/12-mysql-rds-audit-events.jpg`](screenshots/12-mysql-rds-audit-events.jpg) — 77,733 raw events (`42,541` `stream:mysql` + `35,192` `aws:rds:audit`); `Statistics (0)` due to schema mismatch.*

- See [`TROUBLESHOOTING.md`](TROUBLESHOOTING.md) item **3.7** — `stream:mysql` uses `login` instead of `user`, while `aws:rds:audit` is comma-delimited text requiring `rex` parsing.

---

### 10. Sysmon / Targeted Pivots *(Planned)*

- Planned deep-dive lens for process-creation (`EventCode=1`) and network-connection (`EventCode=3`) correlation on `BSTOLL-L` and other Windows endpoints before assigning verdicts.

---

## Phase 2 — Case Notes & Threat Intelligence (Tier 1)

### Threat Intelligence Reference Table

Statuses follow honest Tier 1 discipline: **`Pending`** (not yet investigated), **`Baseline`** (expected noise/SaaS or closed triage), or **`Needs Review`** (warrants deeper pivot before escalating).

| Indicator | Source | What to Check | Verdict |
| :--- | :--- | :--- | :--- |
| `gacrux.i-06fea586f3d3c8ce8`, `gacrux.i-0920036c8ca91e501`, `gacrux.i-09cbc261e84259b54`, `gacrux.i-0cc93bade2b3cba63` | `osquery:results`, `stream:dns` | Checked shell history (`ec2-user`), mounts/devices/kernel modules, crontab (`reboot`), and DNS (`46,380`). `pack_fim_file_events` returned no results in this view; pivoted to `stats count by host, name` and raw events. | `Baseline` |
| `polaris.cr7wwvryvz40.us-west-1.rds.amazonaws.com` | `stream:dns` (`gacrux*`) | AWS RDS DB endpoint in `us-west-1`. Keep as pivot context for Scenario 1 / cloud SSRF checks. | `Baseline` |
| `ssm.us-west-1.amazonaws.com`, `ec2messages.us-west-1.amazonaws.com`, `gacrux.*.us-west-1.compute.internal` | `stream:dns` (`gacrux*`) | Standard EC2 management/SSM and internal VPC DNS lookups. | `Baseline` |
| `/etc/cron.d/update-motd`, `/etc/cron.d/raid-check`, `/etc/cron.d/0hourly` | `pack_incident-response_crontab` (`username: "reboot"`) | Standard OS maintenance cron entries (`@daily`, `Sun 01:00`, hourly `01`). | `Baseline` |
| `169.254.169.254` | `stream:http` | Confirm whether `1,115` IMDS requests (`200`/`301`) come from expected cloud tooling or potential SSRF. | `Needs Review` |
| `13.125.33.130` | `aws:cloudwatchlogs:vpcflow` | Check IP ownership/reputation and confirm security groups block ports `11211`, `123`, `161`, `17`, `19`, `53` on `172.16.0.178`. | `Needs Review` |
| `34.227.100.38:80` | `stream:http` | Verify service context behind `196` direct-IP HTTP requests returning `404`/`503`. | `Needs Review` |
| `34.215.24.225:443` | `cisco:asa` | Check whether inbound TCP `FIN PSH ACK` denies (`106001`) to `192.168.10.18` reflect stale sessions or scanning. | `Pending` |
| `BSTOLL-L.froth.ly` | `WinEventLog:Security`, `Sysmon` | Correlate `5157` blocks (`4,109`), `4625` count, and `Sysmon` process execution. | `Pending` |
| `splunk.froth.ly` / O365 / OCSP | `stream:dns`, `stream:http` | Expected corporate, SaaS, and certificate-validation traffic matching normal baseline. | `Baseline` |

### Case Note — Scenario 3 (`gacrux*`) Closed as `Baseline`

Full bilingual report with embedded Splunk 9.4.1 evidence: **[`docs/reports/scenario-3-gacrux.md`](docs/reports/scenario-3-gacrux.md)**.

- **Hosts checked (`Baseline`):** `gacrux.i-06fea586f3d3c8ce8`, `gacrux.i-0920036c8ca91e501`, `gacrux.i-09cbc261e84259b54`, `gacrux.i-0cc93bade2b3cba63`.
- **Shell & OS telemetry (`Baseline`):** `ec2-user` admin commands (`ps -ef | grep splunk`, `clear`, `sudo tail -f /var/log/cloud-init-output.log`), mounts (`/dev/pts`), device nodes (`/dev/core`), and standard kernel modules (`ipv6`, `ext4`, `jbd2`, `fscrypto`, `nfnetlink`, `tcp_diag`, `udp_diag`).
- **FIM pivot note:** `pack_fim_file_events` returned **no results** in this lab view, so we pivoted to `stats count by host, name` and raw event inspection instead of assuming missing telemetry.
- **Persistence (`Baseline`):** `pack_incident-response_crontab` (`username: "reboot"`) shows only standard `/etc/cron.d/update-motd`, `/etc/cron.d/raid-check`, and `/etc/cron.d/0hourly`.
- **DNS (`Baseline`, 46,380 events):** `polaris.cr7wwvryvz40.us-west-1.rds.amazonaws.com` (kept as pivot context for Scenario 1 / cloud SSRF), `splunk.froth.ly`, `gacrux.*.us-west-1.compute.internal`, `ssm.us-west-1.amazonaws.com`, and `ec2messages.us-west-1.amazonaws.com`.

---

## Troubleshooting

All setup, mounting, Splunk parsing, and screenshot-transfer fixes (`3.1`–`3.7`) live in **[`TROUBLESHOOTING.md`](TROUBLESHOOTING.md)**.

---

## Repo Structure

```text
BOTSV3_Soc_tier1_Analyse/
├── .gitignore
├── README.md
├── TROUBLESHOOTING.md
├── queries.spl
├── docs/
│   └── reports/
│       └── scenario-3-gacrux.md
└── screenshots/
    ├── 01-index-audit-tstats.png
    ├── 02-dns-top-queries.png
    ├── 03-osquery-top-packs.png
    ├── 04-osquery-shell-history-hosts.png
    ├── 05-wineventlog-top-eventcodes.png
    ├── 06-wineventlog-pivot-eventcodes.png
    ├── 07-cisco-asa-rex-summary.png
    ├── 08-aws-vpcflow-rejects.png
    ├── 09-http-top-sites.png
    ├── 10-aws-cloudtrail-api.png
    ├── 11-host-pivot-gacrux-bstoll.png
    ├── 12-mysql-rds-audit-events.jpg
    ├── 13-gacrux-shell-history-table.png
    ├── 14-gacrux-shell-history-raw.png
    ├── 15-gacrux-osquery-raw-mounts-dev.png
    ├── 16-gacrux-stream-dns.png
    ├── 17-gacrux-kernel-modules.png
    └── 18-gacrux-crontab-reboot.png
```
