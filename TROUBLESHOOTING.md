# Troubleshooting Log — `BOTSV3_Soc_tier1_Analyse`

Real setup, mounting, Splunk parsing, and artifact-transfer issues encountered while running the **Splunk BOTSv3** dataset on **Splunk Enterprise 9.4.1 (Ubuntu VMware)**.

| # | Issue | Cause | Fix Applied |
| :---: | :--- | :--- | :--- |
| **3.1** | Missing `botsv3_data_set` in `/mnt/hgfs` (`cp: cannot stat`) | Archive was not extracted on Windows before sharing, and duplicate Shared Folder entries existed. | Extracted on Windows, cleaned duplicate entries, and remounted with `sudo vmhgfs-fuse .host:/ /mnt/hgfs -o allow_other`. |
| **3.2** | Double-nested app folder in `/opt/splunk/etc/apps/` | App files lived under `botsv3_data_set/botsv3_data_set/`. | Moved contents up one level, removed the duplicate directory, ran `chown -R splunk:splunk`, and restarted Splunk. |
| **3.3** | Index stanza name mismatch | Assumed index name differed from the app folder name. | Verified `default/indexes.conf` (`[botsv3]`) and queried `index=botsv3` on **All time**. |
| **3.4** | Startup warnings in `splunkd.log` | Transient `502` during `webUiStartup`, local-proxy regex warning, and instrumentation int parse error. | Confirmed `splunkd` was running via `splunk status`; non-blocking for local triage. |
| **3.5** | `cisco:asa` Statistics empty | CIM fields (`src_ip`, `dest_port`, `action`) were absent in Statistics. | Parsed `asa_id` and `asa_msg` directly from `_raw` using `rex`. |
| **3.6** | Screenshot transfer errors (`ERR_CONNECTION_REFUSED` & `Errno 98`) | Nothing was listening on port `8000`, and an occupied port raised `Address already in use`. | Staged screenshots in `~/share_imgs`, served via `python3 -m http.server 8011 --bind 0.0.0.0`, then stopped with `Ctrl + C`. |
| **3.7** | `stream:mysql` / `aws:rds:audit` returned `Statistics (0)` | `stats count by` excludes rows with null fields; `stream:mysql` uses `login` instead of `user`, and `aws:rds:audit` is unparsed CSV text. | Inspected the **Events** tab to identify schema differences; split queries or use `fillnull` / `coalesce` / `rex`. |

---

## Quick Verification Commands

```bash
# Confirm Splunk daemon is running
sudo /opt/splunk/bin/splunk status

# Remount VMware shared folders if /mnt/hgfs appears empty
sudo vmhgfs-fuse .host:/ /mnt/hgfs -o allow_other

# Lightweight screenshot transfer server (avoid occupied port 8000)
python3 -m http.server 8011 --bind 0.0.0.0
```
