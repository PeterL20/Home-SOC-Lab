# Detection: Scheduled Task Created via schtasks

## Objective
Detect new scheduled tasks created with `schtasks.exe`. Attackers use scheduled tasks to keep access after a reboot or logon.

## MITRE ATT&CK
- T1053.005 – Scheduled Task/Job: Scheduled Task

## Data source
Sysmon **Event ID 1** (process creation) from PC01, indexed in `sysmon`.

## Lab setup: Atomic Red Team
To generate test activity I installed Invoke-AtomicRedTeam on PC01:
- Took a VM snapshot first.
- Temporarily enabled a NAT adapter for the download, then disabled it again so the lab stays isolated.
- Excluded `C:\AtomicRedTeam` from Defender (lab only), because Defender flags the toolkit.

I read the test with `-ShowDetails` before running it, and ran it only on the lab VM.

## Simulation
Atomic test T1053.005-1 creates two scheduled tasks, then I cleaned them up:

```powershell
Invoke-AtomicTest T1053.005 -TestNumbers 1
Invoke-AtomicTest T1053.005 -TestNumbers 1 -Cleanup
```
The test runs `schtasks /create` for a task at logon and a task at startup (as SYSTEM), each launching `cmd.exe /c calc.exe`.

## Detection search
```spl
index=sysmon "<EventID>1</EventID>" schtasks
| rex "Name='Image'>(?<Image>[^<]+)<"
| rex "Name='CommandLine'>(?<CommandLine>[^<]+)<"
| rex "Name='ParentImage'>(?<ParentImage>[^<]+)<"
| rex "Name='User'>(?<User>[^<]+)<"
| where match(Image,"(?i)schtasks\.exe$") AND match(CommandLine,"(?i)\s/create\s")
| eval trigger=case(match(CommandLine,"(?i)/sc\s+onstart"),"at startup", match(CommandLine,"(?i)/sc\s+onlogon"),"at logon", true(),"other")
| eval runs_as_system=if(match(CommandLine,"(?i)/ru\s+system"),"yes","no")
| table _time, host, User, ParentImage, trigger, runs_as_system, CommandLine
```
- The first `where` condition keeps only `schtasks.exe` itself, so the `cmd.exe` wrapper events and the `/delete` cleanup commands are ignored.
- `trigger` and `runs_as_system` help an analyst judge risk quickly. A task that runs at startup as SYSTEM is higher risk.

## Alert configuration
- Scheduled, cron `*/5 * * * *`
- Time range: last 15 minutes
- Trigger when number of results > 0, throttle 15 minutes
- Severity: High
- Action: Add to Triggered Alerts

## Result
The search returned two events: an "at logon" task and an "at startup" task running as SYSTEM, both created by `LAB\Administrator` through `cmd.exe`. The alert triggered at HH:MM UTC.

<img width="1568" height="468" alt="image" src="https://github.com/user-attachments/assets/b3983744-b480-4992-9662-8efa1402764c" />

<img width="1568" height="307" alt="image" src="https://github.com/user-attachments/assets/d0a98104-839c-44de-802b-8e4c9bd96496" />


## How an analyst would triage this
- Who created the task, and from which parent process? A task created from a script, Office app or browser is much more suspicious than one from an admin tool.
- What does the task run (`/tr`)? Look for cmd, PowerShell, scripts in user folders, or unfamiliar executables.
- Does it run as SYSTEM or at startup or logon, which gives persistence?
- Is there a change ticket or known software installer behind it?

## Limitations
- Tasks created through PowerShell (`Register-ScheduledTask`) or other APIs don't run `schtasks.exe`, so this search would miss them. A second detection on Windows event 4698 (task created) would help.
- Many legitimate programs create scheduled tasks, such as updaters, so a baseline of known tasks would reduce noise.
- It relies on `rex` patterns over Sysmon XML, which would be simpler with the Splunk Add-on for Sysmon.

## References
- MITRE ATT&CK T1053.005: https://attack.mitre.org/techniques/T1053/005/
- Atomic Red Team: https://github.com/redcanaryco/atomic-red-team
