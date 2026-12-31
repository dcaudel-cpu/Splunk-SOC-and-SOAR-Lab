# Guide 02: SPL Fundamentals, Field Extraction & Baseline Noise Filtering

This guide documents building core **Search Processing Language (SPL)** investigation skills in **Splunk Enterprise (`10.9.0.3`)** using live Sysmon telemetry forwarded from `DC-Company` (`Win-DC01`, `192.168.56.10`). Focusing on everyday Tier 1/Tier 2 SOC analyst workflows, it covers statistical aggregation (`stats`), calculated fields (`eval`), regex field extraction (`rex`), CSV allowlist lookups (`lookup`), and filtering high-volume Windows baseline noise to surface anomalous process execution.

---

## 🎯 Objectives

* **Master Core SOC SPL Pipelines:** Use `stats`, `eval`, `where`, and `sort` to transform raw Sysmon XML events into actionable process-tree summaries.
* **Extract Custom Fields with `rex`:** Parse executable filenames and PowerShell flags directly from `CommandLine` and `Image` fields when out-of-the-box extractions need enrichment.
* **Build a Baseline Allowlist Lookup (`baseline_processes.csv`):** Create and upload a Splunk CSV lookup table on Kali (`192.168.56.101`) to suppress noisy administrative binaries (`splunkd.exe`, `svchost.exe`, `MicrosoftEdgeUpdate.exe`, `MpCmdRun.exe`).
* **Isolate High-Signal Anomalies:** Filter out routine `NT AUTHORITY\SYSTEM` noise to highlight interactive user commands and living-off-the-land binaries (LOLBins).

---

## 🛡️ Lab Safeguards & Search Hygiene

* **Scoped Index & Time Windows:** Always specify `index=sysmon` and a tight time picker (such as **Last 15 minutes** or **Last 60 minutes**) rather than `index=*` over `All time` to conserve RAM on Kali (`6 GB RAM`).
* **Non-Destructive Noise Filtering:** Suppressing benign processes via SPL lookups and macros preserves 100% of raw forensic telemetry on disk while keeping analyst triage views clean.

---

## 📊 Step 1: SPL Aggregation & Process-Tree Profiling (`stats` & `eval`)

Open **Splunk Web** (`http://192.168.56.101:8000`) → **Search & Reporting**, set the time picker to **Last 15 minutes** (or **Last 60 minutes**), and run the following queries against `DC-Company` (`Win-DC01`):

```spl
# 1. Profile the noisiest Sysmon EventCodes on DC-Company
index=sysmon host="DC-Company"
| stats count by EventCode
| eval event_description=case(
    EventCode==1, "Process Creation",
    EventCode==3, "Network Connection",
    EventCode==7, "Image Loaded",
    EventCode==11, "File Created",
    EventCode==12 OR EventCode==13, "Registry Event",
    EventCode==22, "DNS Query",
    true(), "Other Sysmon Event"
)
| table EventCode, event_description, count
| sort - count
```

```spl
# 2. Group Process Creation (EventCode 1) by ParentImage -> Image relationship
index=sysmon host="DC-Company" EventCode=1
| stats count values(User) as users by ParentImage, Image
| sort - count
| head 15
```

<img width="1707" height="1117" alt="image" src="https://github.com/user-attachments/assets/f7c994e4-dabd-4e91-92ed-9b36d3641e21" />


<img width="1681" height="1027" alt="Screenshot 2026-12-30 205133" src="https://github.com/user-attachments/assets/81823ca9-03cf-4a22-adc5-4a5e55e64660" />


---

## 🧩 Step 2: Custom Field Extraction & LOLBin Flagging (`rex` & `eval`)

When investigating suspicious command lines, SOC analysts frequently extract short binary names and flag high-risk arguments (such as encoded commands, hidden windows, or remote downloads) inline with `rex` and `eval`:

```spl
index=sysmon host="DC-Company" EventCode=1
| rex field=Image ".*\\\\(?<process_name>[^\\\\]+)$"
| rex field=ParentImage ".*\\\\(?<parent_name>[^\\\\]+)$"
| eval risk_flag=case(
    match(CommandLine, "(?i)(-enc|-encodedcommand|windowstyle\s+hidden|downloadstring|iex)"), "HIGH - Suspicious PowerShell Flag",
    match(process_name, "(?i)^(whoami|net|net1|nltest|ipconfig|systeminfo|tasklist)\.exe$"), "MEDIUM - Discovery Binary",
    true(), "LOW - Routine Execution"
)
| stats count values(CommandLine) as sample_commands by risk_flag, User, parent_name, process_name
| rename User as user
| sort risk_flag, - count
```

<img width="1715" height="1045" alt="image" src="https://github.com/user-attachments/assets/f733c36e-499b-48d8-8f25-a78c159ef15c" />


---

## 🗂️ Step 3: Build a Baseline Allowlist Lookup (`baseline_processes.csv`)

Notice from Step 1 that routine `SplunkUniversalForwarder`, `svchost.exe`, `MicrosoftEdgeUpdate.exe`, and Windows Defender (`MpCmdRun.exe`) processes generate the vast majority of `NT AUTHORITY\SYSTEM` events. Create a CSV lookup file on Kali (`192.168.56.101`) to tag known-good baseline processes so you can filter them out during threat hunts:

```bash
mkdir -p ~/splunk-lab

cat << 'EOF' > ~/splunk-lab/baseline_processes.csv
process_name,parent_name,expected_user,disposition
splunk-regmon.exe,splunkd.exe,NT AUTHORITY\SYSTEM,benign_baseline
splunk-powershell.exe,splunkd.exe,NT AUTHORITY\SYSTEM,benign_baseline
splunk-netmon.exe,splunkd.exe,NT AUTHORITY\SYSTEM,benign_baseline
splunk-admon.exe,splunkd.exe,NT AUTHORITY\SYSTEM,benign_baseline
splunk-MonitorNoHandle.exe,splunkd.exe,NT AUTHORITY\SYSTEM,benign_baseline
MicrosoftEdgeUpdate.exe,svchost.exe,NT AUTHORITY\SYSTEM,benign_baseline
MicrosoftEdgeUpdate.exe,MicrosoftEdgeUpdate.exe,NT AUTHORITY\SYSTEM,benign_baseline
svchost.exe,services.exe,NT AUTHORITY\SYSTEM,benign_baseline
backgroundTaskHost.exe,svchost.exe,NT AUTHORITY\SYSTEM,benign_baseline
MpCmdRun.exe,MsMpEng.exe,NT AUTHORITY\SYSTEM,benign_baseline
taskhostw.exe,svchost.exe,NT AUTHORITY\SYSTEM,benign_baseline
EOF

cat ~/splunk-lab/baseline_processes.csv
```

Register the lookup table and definition in Splunk:

1. Navigate to **Settings → Lookups → Lookup table files → Add new** (or copy the CSV directly to `/opt/splunk/etc/apps/search/lookups/baseline_processes.csv`).
2. Navigate to **Settings → Lookups → Lookup definitions → Add new**, name it `baseline_processes` under the `search` app, set **Type** to `File-based`, and select `baseline_processes.csv`.
3. Validate the lookup in **Search & Reporting**:

```spl
| inputlookup baseline_processes
```

<img width="1710" height="866" alt="Screenshot 2026-12-30 211405" src="https://github.com/user-attachments/assets/c93347b3-6079-414f-a7fc-4f557681b7bb" />


---

## 🔍 Step 4: Filter Baseline Noise & Validate Signal-to-Noise Reduction

Generate a quick burst of interactive discovery commands on `Win-DC01` (`192.168.56.10`) in **Administrator PowerShell** so you have non-baseline activity to hunt:

```powershell
whoami /priv
net user
nltest /domain_trusts
```

Now return to **Splunk Web** → **Search & Reporting** and apply your `baseline_processes` lookup to suppress routine forwarder and OS noise while surfacing the interactive admin commands:

```spl
index=sysmon host="DC-Company" EventCode=1
| rex field=Image ".*\\\\(?<process_name>[^\\\\]+)$"
| rex field=ParentImage ".*\\\\(?<parent_name>[^\\\\]+)$"
| lookup baseline_processes process_name, parent_name OUTPUT disposition
| where isnull(disposition)
| table _time, User, parent_name, process_name, CommandLine
| sort - _time
```

<img width="1706" height="1039" alt="Screenshot 2026-12-30 211803" src="https://github.com/user-attachments/assets/0f250fc8-0294-4424-8b15-7b87c72888f5" />


---

## 🔧 Troubleshooting & Lessons Learned

* **Escaping Backslashes in `rex`:** Inside Splunk SPL double-quoted regex strings, a single literal Windows path backslash (`\`) must be escaped four times (`\\\\`) so SPL passes `\\` to the PCRE regex engine.
* **`stats` Inline Aliasing:** Splunk SPL does not allow `field=alias` inside a `stats ... by` clause; group by the original field (`User`) and rename afterward (`| rename User as user`).
* **CLI Lookup Definition & Permissions:** If the Splunk Web **Lookup definitions** page hangs on low-RAM VMs, register the stanza directly in `/opt/splunk/etc/apps/search/local/transforms.conf`, ensure directory ownership belongs to `splunk:splunk` (`sudo chown -R splunk:splunk /opt/splunk/etc/apps/search/local /opt/splunk/etc/apps/search/lookups`), and reload via `_internal call /servicesNS/nobody/search/data/transforms/lookups/_reload`.
* **Lookup Field Case Sensitivity:** Splunk CSV lookup matching is case-sensitive by default (`svchost.exe` vs. `SVCHOST.EXE`). If Windows logs mixed-case binary names, normalize both sides with `| eval process_name=lower(process_name)` before running `| lookup`.
* **RAM Management on Kali:** If Splunk Web feels sluggish while running `stats` or `lookup` pipelines on Kali (`6 GB RAM`), verify memory headroom with `free -h` and pause Wazuh services temporarily (`sudo systemctl stop wazuh-manager wazuh-indexer wazuh-dashboard`) during active SPL sessions.
