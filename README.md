<div align="center">

<h1>🔍 BOTSV3_Soc_tier1_Analyse</h1>

<p><strong>SOC Tier 1 Investigation Lab — Splunk BOTSv3 Triage, SPL Pivoting &amp; Deployment Troubleshooting</strong></p>

<p>
  <img src="https://img.shields.io/badge/Role-SOC%20Tier%201-0F766E?style=flat-square" alt="Role: SOC Tier 1" />
  <img src="https://img.shields.io/badge/Dataset-Splunk%20BOTSv3-1D4ED8?style=flat-square" alt="Dataset: Splunk BOTSv3" />
  <img src="https://img.shields.io/badge/SIEM-Splunk%20Enterprise%209.4.1-65A637?style=flat-square" alt="SIEM: Splunk Enterprise 9.4.1" />
  <img src="https://img.shields.io/badge/Scenarios-9%20Triage%20Checks-0284C7?style=flat-square" alt="Scenarios: 9 Triage Checks" />
  <img src="https://img.shields.io/badge/Events-1%2C974%2C865-F59E0B?style=flat-square" alt="Events: 1,974,865" />
  <img src="https://img.shields.io/badge/OS-Ubuntu%20%2F%20VMware-E95420?style=flat-square" alt="OS: Ubuntu / VMware" />
</p>

<p>
  <a href="#lab-environment--dataset-verification">Environment</a> ·
  <a href="#phase-1--initial-5-triage-scenarios">Phase 1 (1–5)</a> ·
  <a href="#phase-2--extended-triage-scenarios-69">Phase 2 (6–9)</a> ·
  <a href="#troubleshooting-log">Troubleshooting</a> ·
  <a href="#repo-structure">Repo Structure</a>
</p>

</div>

---

## Overview & Honest Scope

This repository documents a hands-on **SOC Tier 1 analysis** of the public **Splunk BOTSv3** dataset (`froth.ly` fictional enterprise environment) deployed in **Splunk Enterprise 9.4.1** on an Ubuntu VMware virtual machine.

- **Focus:** Practical Tier 1 triage workflows — full-index auditing, baseline vs. anomaly separation, cross-sourcetype host pivoting, `rex` parsing when CIM fields are missing, schema mismatch diagnosis, and clear documentation of troubleshooting steps.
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
| **Top Sourcetypes** | `syslog` (`283,976`), `stream:ip` (`227,872`), `osquery:results` (`219,997`), `stream:dns` (`218,456`), `winhostmon` (`129,679`), `aws:cloudwatchlogs` (`115,145`), `aws:cloudwatchlogs:vpcflow` (`97,448`), `stream:tcp` (`84,031`), `osquery:info` (`83,961`), `cisco:asa` (`80,192`), `wineventlog:security` (`46,469`), `stream:mysql` (`42,541`), `aws:rds:audit` (`35,192`), `stream:http` (`24,191`), `aws:cloudtrail` (`6,571`) |

```spl
| tstats count where index=* by index, sourcetype | sort - count
```

![01 — Full-History Index and Sourcetype Audit](screenshots/01-index-audit-tstats.png)
*[`screenshots/01-index-audit-tstats.png`](screenshots/01-index-audit-tstats.png) — 1,974,865 total events across 112 index/sourcetype pairs.*

---

## Scenario Summary (All 9 Triage Checks)

All exact SPL queries are also collected with inline notes in [`queries.spl`](queries.spl).

| # | Phase | Scenario | Sourcetype(s) | Event Count | Verdict |
| :---: | :---: | :--- | :--- | :---: | :--- |
| **1** | Phase 1 | [DNS Baseline & Anomalies](#scenario-1--dns-baseline--anomalies-streamdns) | `stream:dns` | `218,456` | Baseline for SaaS; **Item to Review** for internal EC2/RDS names |
| **2** | Phase 1 | [Endpoint Telemetry & Shell History](#scenario-2--endpoint-telemetry--shell-history-osqueryresults) | `osquery:results` | `219,997` (`1,449` pivot) | Baseline for monitoring packs; **Item to Review** for shell history |
| **3** | Phase 1 | [Windows Security Events](#scenario-3--windows-security-events-wineventlogsecurity) | `WinEventLog:Security` | `46,469` (`9,473` pivot) | Baseline for `5156`/`4689`; **Item to Review** for `5157`, `4663`, `4673`, `4625` |
| **4** | Phase 1 | [Firewall Activity & Inbound Denies](#scenario-4--firewall-activity--inbound-denies-ciscoasa) | `cisco:asa` | `80,192` | Baseline for NAT/SSL; **Item to Review** for `106001` inbound denies |
| **5** | Phase 1 | [AWS VPC Flow Rejects](#scenario-5--aws-vpc-flow-rejects-awscloudwatchlogsvpcflow) | `aws:cloudwatchlogs:vpcflow` | `2,727` `REJECT` | **Item to Review** (multi-port probing & service exposure check) |
| **6** | Phase 2 | [HTTP Traffic & Status Codes](#scenario-6--http-traffic--status-codes-streamhttp) | `stream:http` | `24,191` | Baseline for `brew`/MS/OCSP; **Item to Review** for `169.254.169.254` & `34.227.100.38:80` |
| **7** | Phase 2 | [AWS CloudTrail API Activity](#scenario-7--aws-cloudtrail-api-activity-awscloudtrail) | `aws:cloudtrail` | `6,571` | Baseline for Config/Inspector; **Item to Review** for `RunInstances`, `GetCallerIdentity`, `Decrypt`, `ListAccessKeys` |
| **8** | Phase 2 | [Cross-Sourcetype Host Pivot](#scenario-8--cross-sourcetype-host-pivot-gacrux--bstoll-l) | All `botsv3` sourcetypes | `114,023` | **High-Value Correlation** — links 4 `gacrux` EC2 instances & `BSTOLL-L` |
| **9** | Phase 2 | [Database & RDS Audit Activity](#scenario-9--database--rds-audit-activity-streammysql--awsrdsaudit) | `stream:mysql`, `aws:rds:audit` | `77,733` (`0` stats rows) | **Schema Check Needed** — `login` vs. `user` field mismatch |

---

## Phase 1 — Initial 5 Triage Scenarios

### Scenario 1 — DNS Baseline & Anomalies (`stream:dns`)

```spl
index=botsv3 sourcetype="stream:dns"
| stats count by query
| sort - count
| head 20
```

![02 — Top 20 DNS Queries](screenshots/02-dns-top-queries.png)
*[`screenshots/02-dns-top-queries.png`](screenshots/02-dns-top-queries.png) — 218,456 `stream:dns` events (All time).*

- **Baseline traffic:** `splunk.froth.ly` (`5,684`), Microsoft/Office 365 endpoints (`outlook.office365.com`: `721`, `nexusrules.officeapps.live.com`: `340`, `roaming.officeapps.live.com`: `279`, `odc.officeapps.live.com`: `276`, `login.microsoftonline.com`: `226`), and `ssm.us-west-1.amazonaws.com` (`422`).
- **Items to review:** `polaris.cr7wwvryvz40.us-west-1.rds.amazonaws.com` (`814`), `mars.i-08e52f8b5a034012d.us-west-1.compute.internal` (`307`), and `gacrux.i-0920036c8ca91e501.us-west-1.compute.internal` (`239`).

---

### Scenario 2 — Endpoint Telemetry & Shell History (`osquery:results`)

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

- Pivoting into `pack_incident-response_shell_history` (`1,449` events) correlates directly with **`gacrux.i-0920036c8ca91e501`** (also seen in Scenario 1 DNS) and **`hoth`**.
- Additional packs worth tracking during deeper triage: `largest_process` (`910`), `scheduled_tasks` (`569`), and `pack_fim_file_events` (`406`).

---

### Scenario 3 — Windows Security Events (`WinEventLog:Security`)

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
- **Pivot (`9,473` events):**
  - `5157` (Windows Filtering Platform blocked connection, `4,109`) centers solely on **`BSTOLL-L.froth.ly`**.
  - `4673` (`4,122`) and `4663` (`1,239`) span multiple `froth.ly` workstations.
  - `4625` (failed logon) is low (**3** events total on **`MKRAEUS-L.froth.ly`** and **`SEPM`**).

---

### Scenario 4 — Firewall Activity & Inbound Denies (`cisco:asa`)

```spl
index=botsv3 sourcetype="cisco:asa"
| rex "%ASA-\d+-(?<asa_id>\d+):\s+(?<asa_msg>[^:]+)"
| stats count by asa_id, asa_msg
| sort - count
| head 20
```

![07 — Cisco ASA rex Summary](screenshots/07-cisco-asa-rex-summary.png)
*[`screenshots/07-cisco-asa-rex-summary.png`](screenshots/07-cisco-asa-rex-summary.png) — 80,192 events parsed directly from `_raw` using `rex`.*

- **Routine traffic:** `305012` dynamic NAT teardowns (`11,189` TCP, `3,432` UDP), `106023` outbound/inside denies (`7,016` UDP, `1,469` TCP), and SSL handshakes (`725001`–`725007`).
- **Item to review:** `106001` inbound TCP denies from **`34.215.24.225:443`** to **`192.168.10.18`** across high ephemeral ports (`11112`, `12970`, `16205`, `17822`, `20022`, `22990`, `24437`, `30091`, `3069`, `33536`, `34214`, `35638`) with `FIN PSH ACK` flags (12 events each).

---

### Scenario 5 — AWS VPC Flow Rejects (`aws:cloudwatchlogs:vpcflow`)

```spl
index=botsv3 sourcetype="aws:cloudwatchlogs:vpcflow" REJECT
| rex "(?<src_ip>\d+\.\d+\.\d+\.\d+)\s+(?<dst_ip>\d+\.\d+\.\d+\.\d+)\s+\d+\s+(?<dst_port>\d+)"
| stats count by src_ip, dst_ip, dst_port
| sort - count
| head 20
```

![08 — AWS VPC Flow Rejects](screenshots/08-aws-vpcflow-rejects.png)
*[`screenshots/08-aws-vpcflow-rejects.png`](screenshots/08-aws-vpcflow-rejects.png) — 2,727 `REJECT` events showing multi-port probing patterns.*

- **`13.125.33.130` → `172.16.0.178`:** Repeated rejected traffic targeting common amplification/service ports: `11211` Memcached (`119`), `123` NTP (`100`), `161` SNMP (`100`), `17` QOTD (`100`), `19` Chargen (`100`), and `53` DNS (`100`).
- **Additional rejected probes:** Port `5060` (SIP), `81`, `8000`, `8088`, `3389` (RDP), `1433` (MSSQL), and `8890` toward `172.16.0.178`, `172.16.1.239`, and `172.16.0.149`.

---

## Phase 2 — Extended Triage Scenarios (6–9)

### Scenario 6 — HTTP Traffic & Status Codes (`stream:http`)

```spl
index=botsv3 sourcetype="stream:http"
| stats count values(status) as statuses by site
| sort - count
| head 20
```

![09 — HTTP Top Sites and Status Codes](screenshots/09-http-top-sites.png)
*[`screenshots/09-http-top-sites.png`](screenshots/09-http-top-sites.png) — 24,191 `stream:http` events (All time before 12/29/26 3:56:49 PM).*

- **Baseline traffic:** `www.brewertalk.com` (`4,751`, statuses `0, 200, 304, 404`), OCSP checks (`ocsp.digicert.com`: `534`, `ocsp.comodoca.com`: `146`, `ocsp.godaddy.com`: `135`), Microsoft delivery/weather endpoints, and beer/brewing sites.
- **Items to review:**
  - **`169.254.169.254`** (`1,115` requests, statuses `200, 301`) — AWS EC2 Instance Metadata Service (IMDS); review for potential SSRF or credential-metadata access.
  - **`34.227.100.38:80`** (`196` requests, statuses `404, 503`) — direct IP HTTP traffic returning error codes.
  - Internal IP web traffic (`172.16.0.178`: `1,204`, `172.16.0.127`: `778`, `172.16.0.13`: `768`, `192.168.9.30`: `679`, `172.16.0.145`: `225`).

---

### Scenario 7 — AWS CloudTrail API Activity (`aws:cloudtrail`)

```spl
index=botsv3 sourcetype="aws:cloudtrail"
| stats count by eventSource, eventName, userIdentity.type
| sort - count
| head 20
```

![10 — AWS CloudTrail Top API Calls](screenshots/10-aws-cloudtrail-api.png)
*[`screenshots/10-aws-cloudtrail-api.png`](screenshots/10-aws-cloudtrail-api.png) — 6,571 `aws:cloudtrail` events (All time before 12/29/26 4:01:50 PM).*

- **Baseline / automation:** `config.amazonaws.com` (`DescribeConfigRuleEvaluationStatus`: `1,798`, `DescribeConfigRules`: `161`, `PutEvaluations`: `79`, `GetComplianceDetailsByConfigRule`: `64`, `GetComplianceSummaryByConfigRule`: `57`) and `inspector.amazonaws.com` (`ListAssessmentRuns`: `124`, `ListFindings`: `124`).
- **Items to review:**
  - `ec2.amazonaws.com` / **`RunInstances`** / `IAMUser` (`576`) — verify authorized provisioning vs. unauthorized instance creation.
  - `sts.amazonaws.com` / **`GetCallerIdentity`** / `IAMUser` (`304`) — common identity reconnaissance call.
  - `kms.amazonaws.com` / **`Decrypt`** / `AssumedRole` (`247`) — verify role and resource scope.
  - `iam.amazonaws.com` / **`ListAccessKeys`** / `IAMUser` (`59`) and S3 bucket config reads (`GetBucketLocation`: `169`, `GetBucketCors`: `149`, `GetBucketLifecycle`: `145`, `GetBucketLogging`: `145`, `GetBucketTagging`: `145`).

---

### Scenario 8 — Cross-Sourcetype Host Pivot (`gacrux*` & `BSTOLL-L*`)

```spl
index=botsv3 ("gacrux*" OR "BSTOLL-L*")
| stats count by index, sourcetype, host
| sort - count
```

![11 — Cross-Sourcetype Host Pivot](screenshots/11-host-pivot-gacrux-bstoll.png)
*[`screenshots/11-host-pivot-gacrux-bstoll.png`](screenshots/11-host-pivot-gacrux-bstoll.png) — 114,023 events across 29 index/sourcetype/host combinations (page 1 of 2).*

- **Four `gacrux` EC2 instances surfaced:**
  - `gacrux.i-0920036c8ca91e501` — `osquery:results` (`47,098`) + `stream:dns` (`1,556`)
  - `gacrux.i-06fea586f3d3c8ce8` — `osquery:results` (`12,056`) + `stream:dns` (`424`)
  - `gacrux.i-09cbc261e84259b54` — `osquery:results` (`12,047`) + `stream:dns` (`404`)
  - `gacrux.i-0cc93bade2b3cba63` — `osquery:results` (`8,332`) + `stream:dns` (`308`)
- **`BSTOLL-L` multi-source footprint:** `WinEventLog:Security` (`23,812`), `WinHostMon` (`4,959`), `Sysmon/Operational` (`1,048`), `osquery:results` (`273`), `AppLocker/EXE and DLL` (`187`), `Application` (`158`), `AppLocker/Packaged app-Execution` (`152`), `stream:dns` (`147`), `System` (`118`), and `stream:dhcp` (`17`).
- Cross-references also pulled in `syslog` on `splunkhwf.froth.ly` (`767`) and `stream:dns` on `MKRAEUS-L` (`118`).

---

### Scenario 9 — Database & RDS Audit Activity (`stream:mysql` & `aws:rds:audit`)

```spl
index=botsv3 sourcetype IN ("stream:mysql","aws:rds:audit")
| stats count by sourcetype, user, src_ip
| sort - count
| head 20
```

![12 — MySQL and RDS Audit Events](screenshots/12-mysql-rds-audit-events.jpg)
*[`screenshots/12-mysql-rds-audit-events.jpg`](screenshots/12-mysql-rds-audit-events.jpg) — 77,733 raw events (`42,541` `stream:mysql` + `35,192` `aws:rds:audit`); `Statistics (0)` due to field-name mismatch.*

- **Why `Statistics (0)` occurred (good Tier 1 lesson):** `stats count by sourcetype, user, src_ip` drops events whenever **any** group-by field is null. Checking the **Events** tab shows:
  - `aws:rds:audit` logs arrive as comma-delimited text (`QUERY,mysql,...`) with no extracted `user` or `src_ip` field.
  - `stream:mysql` JSON events use **`login`** (e.g., `froth.ly-db1`) rather than `user`.
- **Recommended next query (not yet captured):** Use `coalesce(login, user, "unknown")` and `fillnull value="N/A"` — or split `stream:mysql` and `aws:rds:audit` into separate searches with `rex`.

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
| **3.7** | `stream:mysql` / `aws:rds:audit` returned `Statistics (0)` | `stats count by` excludes rows with null fields; `stream:mysql` uses `login` instead of `user`, and `aws:rds:audit` is unparsed CSV text. | Inspected **Events** tab to identify schema differences; split queries or use `fillnull` / `coalesce` / `rex`. |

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
    ├── 08-aws-vpcflow-rejects.png
    ├── 09-http-top-sites.png
    ├── 10-aws-cloudtrail-api.png
    ├── 11-host-pivot-gacrux-bstoll.png
    └── 12-mysql-rds-audit-events.jpg
```
