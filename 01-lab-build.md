## Goal ##
Build a small Active Directory environment to generate realistic Windows logs for detection practice.



## Virtual machines ##
| VM | OS | RAM | CPUs | Disk | Role |
|---|---|---|---|---|---|
| DC01 | Windows Server 2022 Standard (Desktop Experience) | 4 GB | 2 | 50 GB | Domain controller, DNS |
| PC01 | Windows 11 Enterprise (evaluation) | 4 GB | 2 | 60 GB | Domain-joined client |
| SIEM01 | Ubuntu Server 26.04 LTS | 8 GB | 4 | 100 GB | Splunk Enterprise |

Host: VirtualBox on Windows.

## Networking ##
- **Internal network `labnet`** (10.10.10.0/24): all lab traffic between VMs.
- **NAT**: downloads and updates only. Disabled inside Windows on DC01.
- **Host-only** (192.168.56.0/24): lets the host PC reach the Splunk web UI and SSH into SIEM01.

| VM | labnet IP | DNS |
|---|---|---|
| DC01 | 10.10.10.10 | 10.10.10.10 |
| PC01 | 10.10.10.20 | 10.10.10.10 |
| SIEM01 | 10.10.10.30 | 10.10.10.10 |

## Domain setup ##
1. Installed AD DS and promoted DC01 to a domain controller for a new forest, `lab.local` (NetBIOS `LAB`).
2. Created an OU, `Lab Users`, with five test users and three groups:
   - IT-Admins: jsmith
   - Staff: akhan, mlee, tnguyen
   - Vendors: bwilson
3. Joined PC01 to the domain and signed in as a domain user.

<img width="1430" height="1025" alt="image" src="https://github.com/user-attachments/assets/dda3cd22-d1a2-4a0d-99c3-95c14e597e4a" />

## Verification ##
```powershell
Get-ADDomain | Select-Object DNSRoot, NetBIOSName
(Get-CimInstance Win32_ComputerSystem).Domain
```

<img width="1020" height="516" alt="image" src="https://github.com/user-attachments/assets/5e862443-43cf-40a0-8fad-a4cbd8dc30d6" />


## Problems I hit and how I fixed them ##
- Windows 11 refused to install without TPM and Secure Boot. Fixed with a LabConfig registry bypass during setup.
- Unattended install failed on a trailing dot in the domain name. Rebuilt the VM with a manual install.
- Moved VM folders out of OneDrive after sync problems, then re-attached the disk chain.
