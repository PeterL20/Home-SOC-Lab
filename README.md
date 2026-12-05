# Home-SOC-Lab

A small Active Directory and Splunk lab built in VirtualBox to practise SOC skills: collecting Windows logs, writing detections, simulating attacks and documenting the results.

## Architecture

| VM | OS | Role | IP (labnet) |
|----|----|------|-------------|
| DC01 | Windows Server 2022 | Domain controller (`lab.local`) | 10.10.10.10 |
| PC01 | Windows 11 Enterprise (domain-joined) | Client workstation, attack simulation | 10.10.10.20 |
| SIEM01 | Ubuntu Server 26.04 LTS | Splunk Enterprise | 10.10.10.30 |

- Internal network `labnet` (10.10.10.0/24) connects all three VMs.
- A host-only adapter gives access to the Splunk web interface.

**Log flow:** DC01 and PC01 run Sysmon (SwiftOnSecurity config) and the Splunk Universal Forwarder, which sends Windows Security, System and Sysmon logs to Splunk on SIEM01 (port 9997) into the `wineventlog` and `sysmon` indexes.

## Contents

1. [Lab build](01-lab-build.md)
2. [Logging pipeline](02-logging.md)
3. [Detections](#detections)
4. [Configs](configs/)

## Detections

| # | Detection | Event IDs | MITRE ATT&CK | Write-up |
|---|-----------|-----------|--------------|----------|
| 1 | Multiple failed logons from one source | 4625 | T1110 | [03-failed-logons](03-failed-logons.md) |
| 2 | Successful logon after multiple failures | 4625, 4624 | T1110.001, T1078 | [04-Success-After-Failures](04-Success-After-Failures.md) |
| 3 | Account lockout | 4740 | T1110 | [05-Account-Lockout](05-Account-Lockout.md) |
| 4 | Privileged group change | 4728, 4732, 4756 | T1098 | [06-Privileged-Group-Change](06-Privileged-Group-Change.md) |
| 5 | Encoded PowerShell command | Sysmon 1 | T1059.001, T1027 | [07-Encoded-PowerShell](07-Encoded-PowerShell.md) |
| 6 | Scheduled task created (schtasks) | Sysmon 1 | T1053.005 | [08-Scheduled-Task-Persistence](08-Scheduled-Task-Persistence.md) |
| 7 | Local account created | 4720, Sysmon 1 | T1136.001 | [09-Local-Account-Creation](09-Local-Account-Creation.md) |

Each write-up covers the objective, how I simulated the activity, the Splunk search, the alert settings, the result and its limitations.

## Roadmap

- Sysmon process detection (encoded PowerShell)
- Atomic Red Team tests mapped to MITRE ATT&CK
- Okta and Active Directory integration lab
