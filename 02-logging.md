# 02 - Logging

## Goal ##
Collect Windows Security, System and Sysmon logs from DC01 and PC01 into Splunk so I can search them and build detections.

## Data flow ##
Windows Security / System / Sysmon logs -> Splunk Universal Forwarder -> SIEM01 (Splunk Enterprise, port 9997) -> indexes `wineventlog` and `sysmon`

## 1. Sysmon (DC01 and PC01) ##
Installed Sysmon with the SwiftOnSecurity configuration, which logs process creation, network connections and more.

```powershell
.\Sysmon64.exe -accepteula -i sysmonconfig-export.xml
Get-Service Sysmon64
```

<img width="1004" height="536" alt="image" src="https://github.com/user-attachments/assets/a83842b8-2efe-4bb0-b1e1-fc38955881e8" />

## 2. Splunk Enterprise (SIEM01) ##
- Ubuntu Server 26.04 LTS, static IP 10.10.10.30 on `labnet`.
- Installed the Splunk .deb package, started it, and enabled start on boot.
- Enabled receiving on port **9997**.
- Created two indexes: `wineventlog` and `sysmon`.

<img width="1577" height="1109" alt="image" src="https://github.com/user-attachments/assets/4bfa2f02-059b-4d64-88eb-0907e16abc40" />

<img width="1570" height="512" alt="image" src="https://github.com/user-attachments/assets/94b444c7-2b20-446b-b022-de0b4699b068" />


## 3. Universal Forwarder (DC01 and PC01) ##
Installed the Windows forwarder, pointed at `10.10.10.30:9997`, and ran the service as Local System so it can read the Security log. Then wrote `inputs.conf`:

```ini
[WinEventLog://Security]
index = wineventlog
disabled = 0

[WinEventLog://System]
index = wineventlog
disabled = 0

[WinEventLog://Microsoft-Windows-Sysmon/Operational]
index = sysmon
disabled = 0
renderXml = true
```
Config file: [configs/inputs.conf](configs/inputs.conf)

```powershell
sc.exe config SplunkForwarder obj= LocalSystem
Restart-Service SplunkForwarder
```

## 4. Verification ##
Searched Splunk to confirm both hosts are sending to both indexes:

```
index=* | stats count by index, host
```
Result: DC01 and PC01 appear under both `sysmon` and `wineventlog`.

<img width="1586" height="712" alt="image" src="https://github.com/user-attachments/assets/503671ee-e92b-4d44-a52e-f8047f0c6a0a" />


## Lessons learned ##
- The forwarder only reads `inputs.conf` when it starts. If the service is already running, `Start-Service` does nothing, so use `Restart-Service`.
- The Security log needs the forwarder to run as Local System.
- Check connectivity first (`Test-NetConnection 10.10.10.30 -Port 9997`), then the forwarder log, before assuming the config is wrong.
- Sysmon events arrive as raw XML, so fields aren't extracted yet.

## Next ##
- Add field extraction for Sysmon events.
- Detection exercise 1: failed logons and password spraying (Event IDs 4625 and 4776).
