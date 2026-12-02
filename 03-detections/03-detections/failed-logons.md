# Detection: Multiple Failed Logons From One Source #

## Summary ##
I simulated a password-guessing attack from a domain-joined workstation (PC01) against a domain account on the domain controller (DC01). I then built a Splunk alert that detects bursts of failed logons from one source, tested it, and fixed a problem with my first version.

## MITRE ATT&CK ##
- **T1110 - Brute Force**
  - T1110.001 Password Guessing
  - T1110.003 Password Spraying (covered by the `accounts_targeted` field in the detection)

## Environment ##
- DC01: Windows Server 2022 domain controller (`lab.local`)
- PC01: Windows 11, domain-joined, IP 10.10.10.20
- SIEM01: Splunk Enterprise. Logs arrive through Universal Forwarders into the `wineventlog` index.

## Attack simulation ##
From PC01, using a normal domain user's PowerShell, I tried 8 wrong passwords for `jsmith` against DC01:

```powershell
1..8 | ForEach-Object { net use \\10.10.10.10\IPC$ /user:LAB\jsmith "WrongPass$_" 2>$null }
```
I ran this twice, at about 09:30 UTC and 09:45 UTC.

## Evidence ##
Each refused logon creates a Windows Security **event 4625** (an account failed to log on) on DC01.

Basic search:
```
index=wineventlog EventCode=4625
| eval target_user=mvindex(Account_Name,-1)
| stats count by target_user, Source_Network_Address
```
Result: 8 failures for `jsmith` from `10.10.10.20`, plus 1 failure for `administrator` from `::1` (the DC itself, probably a mistyped password).

> Each 4625 event contains two account names: the account making the request and the account that failed. `mvindex(Account_Name,-1)` picks the target account.

<img width="3132" height="936" alt="8 failed login attempts" src="https://github.com/user-attachments/assets/65ede3b2-7c63-4641-b709-e23c5bea5489" />

## Detection logic ##
```
index=wineventlog EventCode=4625
| eval target_user=mvindex(Account_Name,-1)
| bin _time span=5m
| stats count, dc(target_user) as accounts_targeted by _time, Source_Network_Address
| where count>=5
```
- Counts failures per source in 5-minute windows.
- Alerts at 5 or more failures from one source.
- `accounts_targeted` shows the attack type: one account with many failures suggests brute force, and many accounts with few failures each suggests password spraying.

## Alert configuration ##
- Name: Multiple failed logons from one source
- Type: scheduled, cron `*/5 * * * *`, time range: last 15 minutes
- Trigger when number of results is greater than 0
- Throttle: 10 minutes
- Action: Add to Triggered Alerts

<img width="869" height="1164" alt="image" src="https://github.com/user-attachments/assets/0d3c48c4-c8c7-479c-aecc-bc189c4c62e0" /> 

## Result ##
The alert triggered after both test runs (09:45 and 09:55 UTC).

Detection results by 5-minute window:

| Window (UTC) | Source | Failures | Accounts targeted |
|---|---|---|---|
| 09:30 | 10.10.10.20 | 8 | 1 |
| 09:45 | 10.10.10.20 | 7 | 1 |

<img width="1689" height="488" alt="failed logons" src="https://github.com/user-attachments/assets/8b174a5e-375c-4d88-892e-175ee9f976fb" />



## Triage ##
If this alert fired in a real environment, I would:
1. **Check the source.** Is it an internal workstation, a server or an external address?
2. **Check the targets.** Which accounts? Admin or service accounts raise the severity.
3. **Look for a success.** Did a successful logon (event 4624) follow from the same source? If so, treat it as a likely compromise.
4. **Look for innocent causes.** A mistyped password, a saved old password or a service using a stale credential.
5. **Respond.** Contact the user, check the source host, reset the password if needed, and escalate if there is any sign of success.

## Problems and lessons ##
- **First version had no threshold.** I saved the alert from a basic `stats` search, so it would have fired on a single failed logon (the lone `::1` one included). I added `where count>=5` after checking the saved alert's results.
- **Fixed time windows can split a burst.** My 8 attempts in the second run were split across two windows (7 and 1), and the 1 fell below the threshold. A sliding window using `streamstats` would be more accurate.
- **Duplicate account fields.** Event 4625 has two `Account_Name` values, so a naive search shows a confusing second row until the target account is isolated.

## Limitations and next steps ##
- The threshold of 5 per 5 minutes is arbitrary and would need tuning in a real environment.
- This detects failures only. Next I'll add a search for a **successful logon (4624) after a burst of failures**, plus account lockout (4740).
