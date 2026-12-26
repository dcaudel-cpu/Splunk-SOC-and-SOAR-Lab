# Guide 01: Splunk Enterprise Deployment & Windows Universal Forwarder Ingestion

This guide documents deploying **Splunk Enterprise** on the Kali Linux VM (`192.168.56.101`) inside the isolated VirtualBox Host-Only lab (`192.168.56.0/24`) and configuring the **Splunk Universal Forwarder** on `Win-DC01` (`192.168.56.10`) to stream Windows Security and Sysmon telemetry into Splunk.

---

## 🎯 Objectives

* **Deploy Splunk Enterprise on Kali:** Install Splunk Enterprise into `/opt/splunk` on `192.168.56.101`, enable boot-start, and configure a receiving listener on TCP port `9997` without conflicting with existing Wazuh SIEM ports (`1514`, `1515`, `443`, `55000`).
* **Configure Splunk Indexes & Add-ons:** Create dedicated `windows` and `sysmon` indexes and install the official **Splunk Add-on for Sysmon** (Splunkbase App `5709`) so incoming XML events parse into CIM-compliant fields.
* **Enroll `Win-DC01` via Universal Forwarder:** Install the Splunk Universal Forwarder on `Win-DC01` (`192.168.56.10`) and configure `inputs.conf` and `outputs.conf` to forward Security and Sysmon logs over `192.168.56.0/24`.
* **Verify Ingestion in Splunk Search:** Confirm live Windows and Sysmon events are indexed and searchable via SPL.

---

## 🛡️ Lab Safeguards & Port Isolation

* **Host-Only Isolation (`192.168.56.0/24`):** All Splunk Web UI (`8000`), Splunk Management (`8089`), and Forwarder Receiver (`9997`) traffic remains strictly inside the VirtualBox Host-Only subnet (`192.168.56.0/24`).
* **Coexistence with Wazuh SIEM:** Wazuh uses TCP `1514`/`1515` for agent communication and TCP `443` for its dashboard. Splunk Enterprise uses TCP `8000` (Web UI), TCP `8089` (management), and TCP `9997` (log ingestion), allowing both SIEM platforms to run side by side on Kali without port collisions.

| Service / Component | Host | IP Address | Port(s) | Purpose |
| :--- | :--- | :--- | :--- | :--- |
| **Splunk Web UI** | `kali` | `192.168.56.101` | `TCP 8000` | Browser interface for SPL search, dashboards, and alerts |
| **Splunk Receiver** | `kali` | `192.168.56.101` | `TCP 9997` | Receives forwarded logs from `Win-DC01` Universal Forwarder |
| **Splunk Management** | `kali` | `192.168.56.101` | `TCP 8089` | Splunk REST API and CLI administration |
| **Universal Forwarder** | `Win-DC01` | `192.168.56.10` | Outbound `9997` | Streams `Security` and `Microsoft-Windows-Sysmon/Operational` logs |

---

## 🖥️ Step 1: Install Splunk Enterprise on Kali (`192.168.56.101`)

Download the latest Linux `.deb` package from the [Splunk Enterprise Free Trial & Downloads](https://www.splunk.com/en_us/download.html) page (using a free Splunk.com account) into `~/Downloads` on Kali, then install and start Splunk Enterprise:

    cd ~/Downloads

    # Install the Splunk Enterprise .deb package into /opt/splunk
    sudo dpkg -i splunk-*-linux-amd64.deb

    # Set ownership and start Splunk (prompts you to create the 'admin' password)
    sudo chown -R splunk:splunk /opt/splunk
    sudo /opt/splunk/bin/splunk start --accept-license --answer-yes

    # Enable automatic startup on boot
    sudo /opt/splunk/bin/splunk enable boot-start -user splunk

    # Verify Splunk Web (8000) and Management (8089) listeners are active
    ss -tulpn | grep -E "8000|8089"

> 📸 **Screenshot 1 — Splunk Service & Port Verification:** Capture the Kali terminal showing `/opt/splunk/bin/splunk start` completing and `ss -tulpn` confirming TCP ports `8000` and `8089` are listening.

---

## ⚙️ Step 2: Configure Receiving Port (`9997`), Indexes & Sysmon Add-on

Configure Splunk on Kali to listen on TCP `9997` for forwarder connections and create dedicated indexes for Windows Security and Sysmon logs:

    # 1. Enable Splunk receiving on TCP port 9997 (authenticate with your Splunk admin credentials)
    sudo /opt/splunk/bin/splunk enable listen 9997 -auth admin:YourStrongPassword

    # 2. Create dedicated 'windows' and 'sysmon' indexes
    sudo /opt/splunk/bin/splunk add index windows -auth admin:YourStrongPassword
    sudo /opt/splunk/bin/splunk add index sysmon -auth admin:YourStrongPassword

    # 3. Verify port 9997 is listening
    ss -tulpn | grep 9997

Next, install the official [Splunk Add-on for Sysmon](https://splunkbase.splunk.com/app/5709) on Splunk Enterprise so Sysmon XML events map cleanly to CIM fields:

1. Download **Splunk Add-on for Sysmon** (`.tgz` archive) from [Splunkbase App 5709](https://splunkbase.splunk.com/app/5709).
2. Open **Splunk Web** at `http://192.168.56.101:8000` and log in as `admin`.
3. Navigate to **Apps (gear icon) → Install app from file**, upload the `.tgz` file, and restart Splunk when prompted.

> 📸 **Screenshot 2 — Splunk Indexes & Sysmon Add-on:** Capture the Splunk Web **Settings → Indexes** view (or **Manage Apps** screen) showing the `windows` and `sysmon` indexes and the installed **Splunk Add-on for Sysmon**.

---

## 🪟 Step 3: Install & Configure Splunk Universal Forwarder on `Win-DC01`

Download the 64-bit Windows `.msi` installer for **Splunk Universal Forwarder** from [Splunk Downloads](https://www.splunk.com/en_us/download.html), transfer it to `Win-DC01` (`192.168.56.10`), and run a silent installation pointing to Kali (`192.168.56.101:9997`) in an **Administrator PowerShell** prompt:

    # 1. Install Splunk Universal Forwarder silently on Win-DC01
    Start-Process msiexec.exe -Wait -ArgumentList `
        '/i "C:\Users\Administrator\Downloads\splunkforwarder-10.4.0-f798d4d49089-windows-x64.msi" ' +
        'AGREETOLICENSE=yes ' +
        'RECEIVING_INDEXER="192.168.56.101:9997" ' +
        'SPLUNKPASSWORD="YourStrongPassword" ' +
        '/quiet'

    # 2. Configure inputs.conf to forward Windows Security and Sysmon logs
    $localDir = "C:\Program Files\SplunkUniversalForwarder\etc\system\local"
    New-Item -ItemType Directory -Path $localDir -Force | Out-Null

    $inputsContent = @"
    [WinEventLog://Security]
    disabled = 0
    index = windows
    renderXml = true

    [WinEventLog://Microsoft-Windows-Sysmon/Operational]
    disabled = 0
    index = sysmon
    source = XmlWinEventLog:Microsoft-Windows-Sysmon/Operational
    renderXml = true
    "@

    Set-Content -Path "$localDir\inputs.conf" -Value $inputsContent -Encoding ASCII

    # 3. Restart the SplunkForwarder service and verify connection to 192.168.56.101:9997
    Restart-Service SplunkForwarder
    Get-Service SplunkForwarder
    Get-NetTCPConnection -RemoteAddress 192.168.56.101 -RemotePort 9997 -ErrorAction SilentlyContinue |
        Select-Object LocalAddress, LocalPort, RemoteAddress, RemotePort, State

> 📸 **Screenshot 3 — Universal Forwarder Active Connection:** Capture the `Win-DC01` PowerShell terminal confirming `SplunkForwarder` is `Running` with an `Established` TCP connection to `192.168.56.101:9997`.

---

## 🔍 Step 4: Verify Live Telemetry in Splunk Search & Reporting

Open **Splunk Web** (`http://192.168.56.101:8000`) → **Search & Reporting** and run the following SPL queries over **Last 15 minutes** to confirm both indexes are receiving parsed events from `Win-DC01`:

    # 1. Verify event counts across both indexes and hosts
    index IN (windows, sysmon)
    | stats count by index, host, sourcetype

    # 2. Inspect parsed Sysmon Process Creation (EventCode 1) fields from Win-DC01
    index=sysmon EventCode=1
    | table _time, host, User, Image, CommandLine, ParentImage
    | head 10

> 📸 **Screenshot 4 — Splunk Search Ingestion Validation:** Capture the Splunk Search results showing live `windows` and `sysmon` events arriving from `Win-DC01` with extracted `Image`, `CommandLine`, and `ParentImage` fields.

---

## 🔧 Troubleshooting & Lessons Learned

* **MSI Filename Version Match:** If you downloaded a newer Universal Forwarder `.msi` version (such as `10.4.1` or `10.6.x`), update the `.msi` filename in the Step 3 `Start-Process` command before running it.
* **Windows Firewall on `Win-DC01`:** Outbound TCP `9997` is allowed by default on Windows Server, but if `Get-NetTCPConnection` does not show `Established`, verify Kali's firewall allows inbound TCP `9997` on `eth1` (`192.168.56.101`) via `sudo ufw status`.
* **RAM Management on Kali:** Because Kali (`6 GB RAM`) is hosting both Wazuh SIEM and Splunk Enterprise, check free memory with `free -h`. If RAM gets tight during heavy indexing, temporarily pause Wazuh (`sudo systemctl stop wazuh-manager wazuh-indexer wazuh-dashboard`) while running Splunk labs and re-enable it afterward.
