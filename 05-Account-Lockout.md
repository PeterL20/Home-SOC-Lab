# Detection: Account Lockout (4740) #

## Objective ##
Alert when an Active Directory account is locked out after repeated bad passwords. A lockout is a common sign of password guessing.

## MITRE ATT&CK ##
- T1110 – Brute Force (T1110.001 Password Guessing)

## Data source ##
Security event **4740** (a user account was locked out), logged on DC01 and indexed in `wineventlog`.

## Lab setup ##
I enabled an account lockout policy on the domain (lab only):

```powershell
Set-ADDefaultDomainPasswordPolicy -Identity lab.local -LockoutThreshold 5 -LockoutDuration 00:10:00 -LockoutObservationWindow 00:10:00
```
This locks an account after 5 bad passwords within 10 minutes, for 10 minutes.

## Simulation ##
From PC01 I sent 6 wrong passwords for `jsmith`:

```powershell
1..6 | ForEach-Object { net use \\10.10.10.10\IPC$ /user:LAB\jsmith "WrongPass$_" 2>$null }
```
I confirmed the lockout with `Get-ADUser jsmith -Properties LockedOut`, then unlocked it with `Unlock-ADAccount jsmith`.

## Detection search ##
```spl
index=wineventlog EventCode=4740
| eval locked_user=mvindex(Account_Name,-1)
| table _time, locked_user, Caller_Computer_Name
```
- `mvindex(Account_Name,-1)` takes the locked account, because the event also holds the subject account (DC01$).
- `Caller_Computer_Name` shows which machine the bad passwords came from.

## Alert configuration ##
- Scheduled, cron `*/5 * * * *`
- Time range: last 15 minutes
- Trigger when number of results > 0
- Throttle: 15 minutes
- Action: Add to Triggered Alerts

## Result ##
The search returned `jsmith` with caller `PC01`. The alert triggered at HH:MM UTC.

<img width="1676" height="576" alt="image" src="https://github.com/user-attachments/assets/2d8ed538-7fbe-4b7d-80b5-60fd21408fc6" />

<img width="1686" height="276" alt="image" src="https://github.com/user-attachments/assets/9d5eb6d3-a387-45e8-a067-4ed8e3b1bf8b" />

## How an analyst would triage this ##
- Is it one user mistyping, or one source locking many accounts (password spraying)?
- Pair it with failed logons (4625) from the same source to find the IP address. Event 4740 only gives a computer name. Status `0xC0000234` on a 4625 means the account was already locked.
- Check whether a service or a phone with a saved old password is retrying. That is a common harmless cause.

## Limitations ##
- Lockouts are logged on the domain controller acting as PDC emulator, so this lab sees them on DC01 only.
- An attacker can also lock accounts on purpose to disrupt users, so a lockout alert is not proof of a successful attack.
- It depends on the lockout policy. With the threshold at 0, no lockout events exist.

## References ##
- MITRE ATT&CK T1110: https://attack.mitre.org/techniques/T1110/
- Microsoft: Event 4740 documentation
