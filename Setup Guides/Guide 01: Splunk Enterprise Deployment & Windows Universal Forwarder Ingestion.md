# Guide 01: Splunk Enterprise Deployment & Windows Universal Forwarder Ingestion

This guide documents deploying **Splunk Enterprise (`10.9.0.3`)** on the Kali Linux VM (`192.168.56.101`) inside the isolated VirtualBox Host-Only lab (`192.168.56.0/24`) and configuring the **Splunk Universal Forwarder** on `Win-DC01` (`192.168.56.10`) to stream Windows Security and Sysmon telemetry into Splunk.

---

## 🎯 Objectives

* **Deploy Splunk Enterprise on Kali:** Install Splunk Enterprise into `/opt/splunk` on `192.168.56.101`, start it under the `splunk` service account, enable boot-start, and configure a receiving listener on TCP port `9997` alongside Wazuh SIEM (`1514`, `1515`, `443`).
* **Configure Indexes, Disk Threshold & Sysmon Add-on:** Create dedicated `windows` and `sysmon` indexes, tune `minFreeSpace` in `server.conf` for lab disk constraints, and install the **Splunk Add-on for Sysmon (`v5.0.2`)** so incoming XML events parse into CIM-compliant fields.
* **Enroll `Win-DC01` via Universal Forwarder:** Transfer and install the Splunk Universal Forwarder (`10.9.0.3`) on `Win-DC01` (`192.168.56.10`) over the Host-Only network and configure `inputs.conf` to forward Security and Sysmon logs.
* **Verify Ingestion in Splunk Search:** Confirm live Windows and Sysmon events are indexed and searchable via SPL.

---

## 🛡️ Lab Safeguards & Port Isolation

* **Host-Only Isolation (`192.168.56.0/24`):** After downloading the installation packages on Kali via a temporary NAT connection, the VM returns to an isolated VirtualBox Host-Only Adapter (`192.168.56.101`). All Splunk Web UI (`8000`), Management (`8089`), and Forwarder (`9997`) traffic stays strictly inside `192.168.56.0/24`.
* **Coexistence with Wazuh SIEM:** Wazuh uses TCP `1514`/`1515` for agent traffic and TCP `443` for its dashboard, while Splunk uses TCP `8000`, `8089`, and `9997`, allowing both SIEM platforms to run side by side without port collisions.

| Service / Component | Host | IP Address | Port(s) | Purpose |
| :--- | :--- | :--- | :--- | :--- |
| **Splunk Web UI** | `kali` | `192.168.56.101` | `TCP 8000` | Browser interface for SPL search, dashboards, and alerts |
| **Splunk Receiver** | `kali` | `192.168.56.101` | `TCP 9997` | Receives forwarded logs from `Win-DC01` Universal Forwarder |
| **Splunk Management** | `kali` | `192.168.56.101` | `TCP 8089` | Splunk REST API and CLI administration |
| **Universal Forwarder** | `Win-DC01` | `192.168.56.10` | Outbound `9997` | Streams `Security` and `Microsoft-Windows-Sysmon/Operational` logs |

---

## 🖥️ Step 1: Install Splunk Enterprise & Stage Forwarder Packages on Kali

With Kali temporarily connected to NAT, download the **Splunk Enterprise Linux `.deb` (`10.9.0.3`)**, the **Splunk Universal Forwarder Windows 64-bit `.msi` (`10.9.0.3`)**, and the **Splunk Add-on for Sysmon (`splunk-add-on-for-sysmon_502.spl`)** into `~/Downloads`, then install Splunk Enterprise and restore the static Host-Only IP (`192.168.56.101`):

    cd ~/Downloads

    # 1. Install the Splunk Enterprise .deb package into /opt/splunk
    sudo dpkg -i splunk-10.9.0.3-*-linux-amd64.deb

    # 2. Set ownership and start Splunk under the 'splunk' user (prompts for admin password)
    sudo chown -R splunk:splunk /opt/splunk
    sudo -u splunk /opt/splunk/bin/splunk start --accept-license --answer-yes

    # 3. Enable automatic startup on boot
    sudo /opt/splunk/bin/splunk enable boot-start -user splunk

    # 4. Switch VirtualBox back to Host-Only Adapter and restore 192.168.56.101
    sudo nmcli con mod "Wired connection 1" ipv4.method manual ipv4.addresses 192.168.56.101/24
    sudo nmcli con up "Wired connection 1"

    # 5. Verify IP, active Splunk ports, and serve ~/Downloads to Win-DC01
    ip -br a
    ss -tulpn | grep -E "8000|8089|9997"
    cd ~/Downloads && python3 -m http.server 8888

<img width="1724" height="869" alt="image" src="https://github.com/user-attachments/assets/3825ebdd-1962-4ade-8f73-e1ae55bbdd28" />

---

## ⚙️ Step 2: Configure Receiving Port (`9997`), Indexes, Disk Threshold & Sysmon Add-on

Open **Splunk Web** at `http://192.168.56.101:8000`, log in as `admin`, and complete the initial indexer configuration:

1. **Create Dedicated Indexes:** Navigate to **Settings → Indexes → New Index**, create `windows` (Events), and repeat to create `sysmon` (Events).
2. **Enable Forwarder Receiving:** Navigate to **Settings → Forwarding and receiving → Configure receiving → Add new**, enter `9997`, and click **Save**.
3. **Install Sysmon Add-on:** Navigate to **Apps (gear icon) → Install app from file**, upload `~/Downloads/splunk-add-on-for-sysmon_502.spl`, and restart Splunk when prompted.
4. **Tune Lab Disk Threshold (`server.conf`):** Clean up the downloaded `.deb`/`.msi` installers and lower Splunk's default `5000 MB` free-space pause threshold to `500 MB` so searches run smoothly on a compact lab disk:

        rm -f ~/Downloads/splunk*.deb ~/Downloads/splunk*.msi ~/Downloads/splunk*.spl

        sudo mkdir -p /opt/splunk/etc/system/local
        sudo tee /opt/splunk/etc/system/local/server.conf << 'EOF'
        [diskUsage]
        minFreeSpace = 500
        EOF

        sudo chown -R splunk:splunk /opt/splunk/etc/system/local/server.conf
        sudo -u splunk /opt/splunk/bin/splunk restart

<img width="1719" height="968" alt="image" src="https://github.com/user-attachments/assets/11e16b5f-b396-4845-a987-51e37630b19a" />

---

## 🪟 Step 3: Install & Configure Splunk Universal Forwarder on `Win-DC01`

In an **Administrator PowerShell** prompt on `Win-DC01` (`192.168.56.10`), pull the Universal Forwarder `.msi` from Kali's temporary HTTP server (`192.168.56.101:8888`), run a silent installation, configure `inputs.conf`, and verify the connection:

    # 1. Download the Universal Forwarder MSI from Kali over the Host-Only network
    $ip   = "192.168.56.101"
    $port = "8888"
    $file = "splunkforwarder-10.9.0.3-ea9017c935fa-windows-x64.msi"
    $url  = "http://" + $ip + ":" + $port + "/" + $file
    $msi  = "C:\Users\Administrator\Downloads\" + $file

    Invoke-WebRequest -Uri $url -OutFile $msi -UseBasicParsing

    # 2. Install Splunk Universal Forwarder silently pointing to 192.168.56.101:9997
    Start-Process msiexec.exe -Wait -ArgumentList `
        "/i `"$msi`" AGREETOLICENSE=yes RECEIVING_INDEXER=`"192.168.56.101:9997`" SPLUNKPASSWORD=`"YourStrongPassword`" /quiet"

    # 3. Configure inputs.conf for Windows Security and Sysmon XML logs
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

    # 4. Restart the service and confirm Established TCP connection to port 9997
    Restart-Service SplunkForwarder
    Get-Service SplunkForwarder
    Get-NetTCPConnection -RemoteAddress 192.168.56.101 -RemotePort 9997 -ErrorAction SilentlyContinue |
        Select-Object LocalAddress, LocalPort, RemoteAddress, RemotePort, State

<img width="1482" height="795" alt="image" src="https://github.com/user-attachments/assets/77d2560c-87b7-46ff-a25f-0321eedc0132" />

---

## 🔍 Step 4: Verify Live Telemetry in Splunk Search & Reporting

Open **Splunk Web** (`http://192.168.56.101:8000`) → **Search & Reporting**, set the time picker to **Last 15 minutes**, and run the following SPL queries (ensuring lowercase `index`) to confirm both indexes are receiving parsed events from `Win-DC01`:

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

* **Permission Denied on `first_install.log`:** After running `chown -R splunk:splunk /opt/splunk`, always launch Splunk with `sudo -u splunk /opt/splunk/bin/splunk start` rather than running `splunk start` directly as `root`.
* **`The minimum free disk space (5000MB) reached`:** Splunk pauses searches by default when free disk space drops below `5000 MB`. Removing the downloaded `.deb`/`.msi` installers and setting `minFreeSpace = 500` in `/opt/splunk/etc/system/local/server.conf` resolves the warning cleanly in a lab VM.
* **Case-Sensitive SPL Operators:** Splunk SPL keywords like `index` and `EventCode` are case-sensitive (`index IN (windows, sysmon)`, not `Index`).
* **RAM Management on Kali:** Because Kali (`6 GB RAM`) hosts both Wazuh SIEM and Splunk Enterprise, check memory with `free -h` and temporarily stop Wazuh services (`sudo systemctl stop wazuh-manager wazuh-indexer wazuh-dashboard`) if extra headroom is needed during heavy SPL searches.
