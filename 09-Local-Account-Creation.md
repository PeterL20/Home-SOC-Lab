# Detection: Local Account Created on a Workstation

## Objective
Detect a new local user account created on a workstation. Attackers create local accounts to keep access to a machine.

## MITRE ATT&CK
- T1136.001 – Create Account: Local Account

## Data source
- Windows Security event **4720** (user account created) from PC01, indexed in `wineventlog`
- Sysmon **Event ID 1** (process creation), used as supporting evidence

## Simulation
Atomic Red Team test T1136.001-4 creates a local user with `net user /add`, then I ran its cleanup:

```powershell
Invoke-AtomicTest T1136.001 -TestNumbers 4
Invoke-AtomicTest T1136.001 -TestNumbers 4 -Cleanup
```

## What the logs show
- **Security log:** 4720 when the account was created and 4726 when the cleanup deleted it. For a local account, the new account's domain is the computer name (`PC01`), not the domain (`LAB`).
- **Sysmon:** the process chain `powershell.exe → cmd.exe → net.exe → net1.exe`, with the command line `net user /add <name> <password>`. The command line includes the password in clear text, which is also useful to an investigator.

## Detection search
```spl
index=wineventlog EventCode=4720
| eval created_by=mvindex(Account_Name,0), new_account=mvindex(Account_Name,-1), target_domain=mvindex(Account_Domain,-1)
| where lower(target_domain)=lower(host)
| table _time, host, created_by, new_account
```
- The first `Account_Name` value is the account that made the change, and the last is the new account.
- Comparing the new account's domain with the host name keeps only **local** accounts, so domain account creation (a different event pattern) is not matched.

## Supporting search (not alerted)
```spl
index=sysmon "<EventID>1</EventID>" "/add"
| rex "Name='CommandLine'>(?<CommandLine>[^<]+)<"
| rex "Name='ParentImage'>(?<ParentImage>[^<]+)<"
| table _time, host, ParentImage, CommandLine
```
This shows how the account was created and from which parent process.

## Alert configuration
- Scheduled, cron `*/5 * * * *`
- Time range: last 15 minutes
- Trigger when number of results > 0, throttle 15 minutes
- Severity: High
- Action: Add to Triggered Alerts

## Result
The search returned the new local account `T1136.001_CMD` on PC01, created by `Administrator`. The alert triggered at HH:MM UTC.

<img width="1806" height="554" alt="image" src="https://github.com/user-attachments/assets/66ceb2bc-0b7f-4023-a3ff-3190a02f4921" /> 

<img width="1825" height="449" alt="image" src="https://github.com/user-attachments/assets/5790635d-5ff1-4d58-9075-01d0d5135e7f" />

## How an analyst would triage this
- Who created it, and was it expected? A help desk or build process may create local admin accounts, but most workstations should have none.
- Check the account's group membership. Was it added to Administrators (event 4732)?
- Look at the process chain in Sysmon. A command run from a script or a strange parent process is suspicious.
- Check for logons by the new account, and whether it was deleted soon after.

## Limitations
- It depends on Security auditing for account management being enabled on the host.
- Accounts created through other methods are still logged as 4720, but the Sysmon supporting search only covers `net user /add`.
- It only covers hosts that forward their Security log.

## References
- MITRE ATT&CK T1136.001: https://attack.mitre.org/techniques/T1136/001/
- Atomic Red Team: https://github.com/redcanaryco/atomic-red-team
