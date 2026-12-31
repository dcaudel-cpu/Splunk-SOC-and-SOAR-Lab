# Guide 03: Detection Engineering — MITRE ATT&CK Tagging, Scheduled Alerts & SOC Triage Dashboard

This guide builds on the baseline noise-filtering pipeline from Guide 02 to engineer production-style **Detection Rules**, **MITRE ATT&CK enrichment**, **Scheduled Alerts**, and a **Tier 1/Tier 2 SOC Triage Dashboard** in **Splunk Enterprise (`10.9.0.3`)**. Using live Sysmon and Windows Security telemetry from `DC-Company` (`Win-DC01`, `192.168.56.10`), it transitions from manual threat hunting to automated, continuous detection.

---

## 🎯 Objectives

* **Build Reusable SPL Macros (`sysmon_base`):** Standardize index scoping, `rex` filename extraction, and `baseline_processes` allowlist filtering across all detection rules.
* **Enrich Events with MITRE ATT&CK Tactics & Techniques:** Map suspicious Windows process execution and authentication anomalies to MITRE ATT&CK IDs (`T1059.001`, `T1087`, `T1482`, `T1110`) and assign risk scores.
* **Configure Scheduled Splunk Alerts:** Create automated cron-scheduled detection searches that trigger Notable Events and log alerts to a dedicated `soc_alerts` index.
* **Build a SOC Triage Dashboard (`DC-Company Security Overview`):** Design a 4-panel Splunk Studio / Classic XML dashboard displaying alert severity counts, MITRE ATT&CK breakdown, top anomalous processes, and recent failed logons.

---

## 🛡️ Lab Safeguards & Detection Hygiene

* **Cron Staggering on 6 GB RAM:** Stagger scheduled alert cron schedules (e.g., `*/5 * * * *` and `2-59/5 * * * *`) rather than running every search at `:00` so `splunkd` does not spike CPU/RAM on Kali (`192.168.56.101`).
* **Alert Throttling (Suppression):** Always enable alert throttling (e.g., suppress duplicate alerts per `User, process_name` for 15 minutes) to prevent alert fatigue during burst activity.

---

## 🧩 Step 1: Create a Reusable Search Macro (`sysmon_clean`)

Instead of repeating the same `rex` and `lookup` boilerplate in every detection rule, create a Splunk **Search Macro** that pre-extracts `process_name` and `parent_name` and strips out `baseline_processes`.

1. In **Splunk Web** (`http://192.168.56.101:8000`), navigate to **Settings → Advanced search → Search macros → Add new**.
2. Set **Destination app** to `search` and **Name** to `sysmon_clean`.
3. Paste the following into **Definition** and click **Save**:

```spl
index=sysmon host="DC-Company" EventCode=1
| rex field=Image ".*\\\\(?<process_name>[^\\\\]+)\$"
| rex field=ParentImage ".*\\\\(?<parent_name>[^\\\\]+)\$"
| lookup baseline_processes process_name, parent_name OUTPUT disposition
| where isnull(disposition)
```

*(CLI Fallback if Splunk Web hangs: append the stanza below to `/opt/splunk/etc/apps/search/local/macros.conf`, run `sudo chown -R splunk:splunk /opt/splunk/etc/apps/search/local`, and reload via `_internal call /servicesNS/nobody/search/admin/macros/_reload`.)*

```ini
[sysmon_clean]
definition = index=sysmon host="DC-Company" EventCode=1 | rex field=Image ".*\\\\(?<process_name>[^\\\\]+)\$" | rex field=ParentImage ".*\\\\(?<parent_name>[^\\\\]+)\$" | lookup baseline_processes process_name, parent_name OUTPUT disposition | where isnull(disposition)
iseval = 0
```

Test the macro in **Search & Reporting** (over **Last 15 minutes**):

```spl
`sysmon_clean`
| table _time, User, parent_name, process_name, CommandLine
| sort - _time
```

> 📸 **Screenshot 1 — Reusable Search Macro Validation:** Capture **Search & Reporting** executing `` `sysmon_clean` `` and returning pre-filtered process creation events.

---

## 🎯 Step 2: Engineer a MITRE ATT&CK Detection Rule

Build a correlation query that detects encoded/obfuscated PowerShell execution, Active Directory trust enumeration, and account/privilege discovery—tagging each match with a **MITRE ATT&CK Technique**, **Tactic**, and **Risk Score**:

```spl
`sysmon_clean`
| eval mitre_technique=case(
    match(CommandLine, "(?i)(-enc|-encodedcommand|windowstyle\s+hidden|downloadstring|iex|bypass)"), "T1059.001 - PowerShell",
    match(process_name, "(?i)^nltest\.exe\$"), "T1482 - Domain Trust Discovery",
    match(process_name, "(?i)^(net|net1)\.exe\$") AND match(CommandLine, "(?i)(user|group|localgroup|accounts)"), "T1087.002 - Domain Account Discovery",
    match(process_name, "(?i)^whoami\.exe\$"), "T1033 - System Owner/User Discovery",
    match(process_name, "(?i)^(ipconfig|systeminfo|tasklist|quser)\.exe\$"), "T1082 - System Information Discovery",
    true(), null()
)
| where isnotnull(mitre_technique)
| eval mitre_tactic=if(mitre_technique=="T1059.001 - PowerShell", "Execution", "Discovery")
| eval severity=case(
    mitre_technique=="T1059.001 - PowerShell", "HIGH",
    mitre_technique=="T1482 - Domain Trust Discovery" OR mitre_technique=="T1087.002 - Domain Account Discovery", "MEDIUM",
    true(), "LOW"
)
| eval risk_score=case(severity=="HIGH", 80, severity=="MEDIUM", 50, true(), 25)
| table _time, severity, risk_score, mitre_tactic, mitre_technique, User, parent_name, process_name, CommandLine
| sort - _time
```

Generate a fresh test event on `Win-DC01` (`192.168.56.10`) in **Administrator PowerShell** (using a benign Base64-encoded `Get-Date` command so Windows Defender does not block it):

```powershell
powershell.exe -NoProfile -EncodedCommand RwBlAHQALQBEAGEAdABlAA==
nltest /domain_trusts
net user
```

Run the query over **Last 15 minutes** to verify that `T1059.001 - PowerShell` (`HIGH`, score `80`) and `T1482 - Domain Trust Discovery` (`MEDIUM`, score `50`) trigger accurately.

> 📸 **Screenshot 2 — MITRE ATT&CK Enriched Detection Results:** Capture the Splunk table displaying `severity`, `risk_score`, `mitre_tactic`, and `mitre_technique` tags for your simulated activity.

---

## 🚨 Step 3: Save as a Scheduled Splunk Alert

Convert the MITRE ATT&CK detection search into an automated scheduled alert:

1. With the Step 2 query open in **Search & Reporting**, click **Save As → Alert** (top right).
2. Configure the alert settings:
   * **Title:** `SOC-001 - Suspicious PowerShell or AD Discovery on DC-Company`
   * **Description:** `Detects encoded PowerShell arguments and Active Directory/host discovery commands after baseline allowlist filtering.`
   * **Permissions:** `Shared in App`
   * **Alert type:** `Scheduled`
   * **Run on Cron Schedule:** Select **Cron** and enter `*/5 * * * *` (runs every 5 minutes) with **Time range** set to `Last 5 minutes` (`-5m@m` to `now`).
   * **Trigger alert when:** `Number of Results` `is greater than` `0`
   * **Trigger:** `For each result`
   * **Throttle:** Checked — Suppress results containing field value `User, process_name` for `15` minutes.
3. Under **Trigger Actions**, click **+ Add Actions**:
   * Select **Add to Triggered Alerts** and set **Severity** to `High`.
   * *(Optional for Guide 04 SOAR integration)* Click **+ Add Actions → Webhook** or **Run a script** so downstream automation can consume the alert payload.
4. Click **Save**.

Verify the alert status under **Activity → Triggered Alerts** (after triggering one more test command on `Win-DC01` and waiting up to 5 minutes).

> 📸 **Screenshot 3 — Scheduled Alert & Triggered Alerts Queue:** Capture either the **Alert Configuration** summary or the **Activity → Triggered Alerts** view showing `SOC-001` fired.

---

## 📊 Step 4: Build the SOC Triage Dashboard (`DC-Company Security Overview`)

Create a centralized dashboard for Tier 1 SOC analysts to monitor `DC-Company` at a glance:

1. Navigate to **Dashboards** (left sidebar) → **Create New Dashboard**.
2. Set **Dashboard Title** to `DC-Company Security Overview`, select **Classic Dashboards** (lightweight on 6 GB RAM), and click **Create**.
3. Click **Add Panel** to add the following four panels (all scoped to **Last 60 minutes**):

* **Panel 1 — Single Value: Non-Baseline Process Count**
  ```spl
  `sysmon_clean` | stats count
  ```
* **Panel 2 — Pie / Bar Chart: Detections by MITRE ATT&CK Technique**
  ```spl
  `sysmon_clean`
  | eval mitre_technique=case(
      match(CommandLine, "(?i)(-enc|-encodedcommand|windowstyle\s+hidden|downloadstring|iex|bypass)"), "T1059.001 - PowerShell",
      match(process_name, "(?i)^nltest\.exe\$"), "T1482 - Domain Trust Discovery",
      match(process_name, "(?i)^(net|net1)\.exe\$") AND match(CommandLine, "(?i)(user|group|localgroup|accounts)"), "T1087.002 - Domain Account Discovery",
      match(process_name, "(?i)^whoami\.exe\$"), "T1033 - System Owner/User Discovery",
      true(), null()
  )
  | where isnotnull(mitre_technique)
  | stats count by mitre_technique
  ```
* **Panel 3 — Statistics Table: Windows Failed Logons (`EventCode=4625`, Brute-Force Watch)**
  ```spl
  index=windows host="DC-Company" EventCode=4625
  | stats count values(IpAddress) as source_ips by TargetUserName, SubStatus
  | sort - count
  ```
* **Panel 4 — Statistics Table: Recent Unfiltered Process Executions**
  ```spl
  `sysmon_clean`
  | table _time, User, parent_name, process_name, CommandLine
  | sort - _time
  | head 15
  ```

4. Click **Save** and arrange the panels cleanly into a 2x2 grid.

> 📸 **Screenshot 4 — DC-Company Security Overview Dashboard:** Capture the full 4-panel dashboard displaying live detection metrics and recent non-baseline process activity.

---

## 🔧 Troubleshooting & Lessons Learned

* **Backticks in Splunk Macros:** Calling a macro in SPL requires backticks (`` `sysmon_clean` ``), not single quotes (`'sysmon_clean'`). Using single quotes will trigger a syntax error.
* **Sub-Minute Cron Latency:** Scheduled searches run at the start of the cron minute (`:00`, `:05`, `:10`). If an event arrives 2 seconds late due to forwarder batching, use `-6m@m` to `-1m@m` as the alert time window to avoid missing boundary events.
* **Keep Classic Dashboards on Low-RAM VMs:** Splunk **Classic Dashboards** render significantly faster and consume less browser/JVM memory on a 6 GB Kali VM than **Dashboard Studio**.
