# Scenario 3 (`gacrux*`) — BOTSv3 SOC Tier 1 Triage Report
# تقرير فرز السيناريو 3 (`gacrux*`) — BOTSv3 SOC Tier 1

| Field | Value |
| :--- | :--- |
| **Role / الدور** | SOC Tier 1 |
| **SIEM** | Splunk Enterprise 9.4.1 (Ubuntu VMware) |
| **Scope / النطاق** | `index=botsv3`, `host="gacrux*"` (All time) |
| **Verdict / القرار** | **`Baseline`** (Closed / مغلق مبدئياً — no clear indicators of compromise in this view) |

---

## Executive Summary / الخلاصة التنفيذية

Based on verified Splunk 9.4.1 outputs across `osquery:results` (**79,533** events) and `stream:dns` (**46,380** events) on the four `gacrux*` AWS EC2 hosts, **no clear indicators of compromise** were observed in this triage view. Activity is classified as **`Baseline`**, while keeping `polaris.cr7wwvryvz40.us-west-1.rds.amazonaws.com` as pivot context for Scenario 1 / cloud SSRF checks.

بناءً على فحص مخرجات Splunk 9.4.1 الفعلية لـ `osquery:results` و`stream:dns` على مضيفي `gacrux*` الأربعة، لا توجد مؤشرات اختراق واضحة في هذا العرض؛ ويُصنَّف النشاط كـ **`Baseline`** مع الإبقاء على نطاق قاعدة البيانات `polaris.*.rds.amazonaws.com` كنقطة ربط للسيناريوهات اللاحقة.

### Hosts in Scope / المضيفون ضمن النطاق
- `gacrux.i-06fea586f3d3c8ce8`
- `gacrux.i-0920036c8ca91e501`
- `gacrux.i-09cbc261e84259b54`
- `gacrux.i-0cc93bade2b3cba63`

---

## 1. Shell History (`pack_incident-response_shell_history`) / سجل الأوامر

```spl
index=botsv3 sourcetype="osquery:results" host="gacrux.i-0920036c8ca91e501" name="pack_incident-response_shell_history"
| table _time, host, columns.username, columns.command
| sort - _time
```

![13 — gacrux shell history table](../../screenshots/13-gacrux-shell-history-table.png)
*[`screenshots/13-gacrux-shell-history-table.png`](../../screenshots/13-gacrux-shell-history-table.png) — 9 events on `2018-08-20 14:04:02` (`ec2-user`).*

![14 — gacrux shell history raw event](../../screenshots/14-gacrux-shell-history-raw.png)
*[`screenshots/14-gacrux-shell-history-raw.png`](../../screenshots/14-gacrux-shell-history-raw.png) — Raw JSON confirmation (`history_file: /home/ec2-user/.bash_history`, `shell: /bin/bash`, `action: added`).*

- **Findings / النتائج:** Standard administrative commands by `ec2-user`: `ps -ef | grep splunk` (and typos `spluink`, `spl`, `stre`), `clear`, and `sudo tail -f /var/log/cloud-init-output.log`.
- **Verdict:** **`Baseline`**

---

## 2. FIM Pivot Note & OS Telemetry / فحص سلامة الملفات والقياس النظامي

> **FIM Pivot Note (`pack_fim_file_events`):** `pack_fim_file_events` returned **no results** in this lab view, so we pivoted to `stats count by host, name` and raw event inspection (`stats count by host, _raw`) instead of assuming missing telemetry.
>
> **ملاحظة فحص سلامة الملفات:** لم تُسجَّل نتائج لحزمة `pack_fim_file_events` في هذا العرض؛ لذلك تم التحقق من الأسماء الفعلية والمخرجات الخام بدلاً من افتراض غياب البيانات.

```spl
index=botsv3 sourcetype="osquery:results" host="gacrux*"
| stats count by host, _raw
| sort - count
| head 10
```

![15 — gacrux osquery raw mounts and device nodes](../../screenshots/15-gacrux-osquery-raw-mounts-dev.png)
*[`screenshots/15-gacrux-osquery-raw-mounts-dev.png`](../../screenshots/15-gacrux-osquery-raw-mounts-dev.png) — 79,533 `osquery:results` events showing `mounts` (`/dev/pts`), `shell_history`, and `device_nodes` (`/dev/core`).*

![17 — gacrux kernel modules](../../screenshots/17-gacrux-kernel-modules.png)
*[`screenshots/17-gacrux-kernel-modules.png`](../../screenshots/17-gacrux-kernel-modules.png) — `pack_hardware-monitoring_kernel_modules` on `gacrux.i-06fea586f3d3c8ce8`.*

- **Mounts & device nodes:** `/dev/pts` (`devpts`), `/dev/core` (`regular`, `mode: 0400`).
- **Kernel modules (`username: "reboot"`):** Standard Linux networking/storage modules including `ipv6`, `ext4`, `jbd2`, `fscrypto`, `nfnetlink`, `tcp_diag`, `udp_diag`, `inet_diag`, `crc16`, `crc_ccitt`, `mbcache`, `binfmt_misc`, `mousedev`, `psmouse`, `evdev`, `button`.
- **Verdict:** **`Baseline`**

---

## 3. Persistence Check (`pack_incident-response_crontab`) / المهام المجدولة

![18 — gacrux crontab entries under reboot](../../screenshots/18-gacrux-crontab-reboot.png)
*[`screenshots/18-gacrux-crontab-reboot.png`](../../screenshots/18-gacrux-crontab-reboot.png) — Standard OS cron entries under `username: "reboot"` on `gacrux.i-06fea586f3d3c8ce8` (`2018-08-20 14:24:28 UTC`).*

| Path | Schedule | Command | Verdict |
| :--- | :--- | :--- | :--- |
| `/etc/cron.d/update-motd` | `@daily` | `root /sbin/start --quiet update-motd` | `Baseline` |
| `/etc/cron.d/raid-check` | `0 1 * * Sun` | `root /usr/sbin/raid-check` | `Baseline` |
| `/etc/cron.d/0hourly` | `01 * * * *` | `root run-parts /etc/cron.hourly` | `Baseline` |

---

## 4. DNS Telemetry (`stream:dns`) / استعلامات DNS

```spl
index=botsv3 sourcetype="stream:dns" host="gacrux*"
| stats count by host, query
| sort - count
| head 20
```

![16 — gacrux stream:dns top queries](../../screenshots/16-gacrux-stream-dns.png)
*[`screenshots/16-gacrux-stream-dns.png`](../../screenshots/16-gacrux-stream-dns.png) — 46,380 `stream:dns` events across `gacrux*` (All time).*

- **Key domains observed / النطاقات الرئيسية:**
  - `polaris.cr7wwvryvz40.us-west-1.rds.amazonaws.com` (RDS DB — `478` on `i-0920036c8ca91e501`, `126` on `i-06fea586f3d3c8ce8`, `122` on `i-09cbc261e84259b54`, `88` on `i-0cc93bade2b3cba63`)
  - `splunk.froth.ly` (lab Splunk/monitoring — `478`, `126`, `122`, `90`)
  - `gacrux.*.us-west-1.compute.internal` (internal EC2 self-resolution)
  - `ssm.us-west-1.amazonaws.com` (`144`, `38`, `26`) and `ec2messages.us-west-1.amazonaws.com` (`32`)
- **Verdict:** **`Baseline`** *(keep `polaris.cr7wwvryvz40.us-west-1.rds.amazonaws.com` as pivot context for Scenario 1 / cloud SSRF)*

---

## Threat Intelligence Tracker Entries / جدول تتبع الاستخبارات التهديدية

| Indicator / Artifact | Type | Context / Source | Tier 1 Verdict | Notes |
| :--- | :--- | :--- | :--- | :--- |
| `gacrux.i-06fea586f3d3c8ce8`, `gacrux.i-0920036c8ca91e501`, `gacrux.i-09cbc261e84259b54`, `gacrux.i-0cc93bade2b3cba63` | Host (AWS EC2) | `osquery:results`, `stream:dns` (`botsv3`) | `Baseline` | No results for `pack_fim_file_events`; pivoted to `stats count by host, name` & raw events. |
| `polaris.cr7wwvryvz40.us-west-1.rds.amazonaws.com` | Domain (RDS) | `stream:dns` (`gacrux*`) | `Baseline` | AWS RDS endpoint in `us-west-1`; retain as pivot context for Scenario 1 / cloud SSRF. |
| `splunk.froth.ly` | Domain (Lab) | `stream:dns` (`gacrux*`) | `Baseline` | Lab Splunk/monitoring domain. |
| `ssm.us-west-1.amazonaws.com`, `ec2messages.us-west-1.amazonaws.com` | Domain (AWS) | `stream:dns` (`gacrux*`) | `Baseline` | Standard EC2 management/SSM endpoints. |
| `gacrux.*.us-west-1.compute.internal` | Domain (Internal) | `stream:dns` (`gacrux*`) | `Baseline` | Internal EC2 DNS resolution. |
| `/etc/cron.d/update-motd`, `/etc/cron.d/raid-check`, `/etc/cron.d/0hourly` | File / Cron | `pack_incident-response_crontab` (`reboot`) | `Baseline` | Standard scheduled OS maintenance jobs on boot/daily/hourly/weekly. |
