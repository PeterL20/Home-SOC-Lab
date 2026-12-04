# Detection: Encoded PowerShell Command

## Objective
Detect PowerShell started with an encoded (base64) command. Attackers use this to hide what a script does and to avoid simple command-line checks.

## MITRE ATT&CK
- T1059.001 – Command and Scripting Interpreter: PowerShell
- T1027 – Obfuscated Files or Information

## Data source
Sysmon **Event ID 1** (process creation) from PC01, indexed in `sysmon`. It records the process, full command line, parent process and user.

## Simulation
On PC01 I ran a harmless encoded command:

```powershell
$enc = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes("whoami"))
powershell -NoProfile -EncodedCommand $enc
```
Sysmon logged two events: PowerShell starting with `-EncodedCommand`, then `whoami.exe` started by that PowerShell.

## Detection search
```spl
index=sysmon "<EventID>1</EventID>"
| rex "Name='Image'>(?<Image>[^<]+)<"
| rex "Name='CommandLine'>(?<CommandLine>[^<]+)<"
| rex "Name='ParentImage'>(?<ParentImage>[^<]+)<"
| rex "Name='User'>(?<User>[^<]+)<"
| where match(Image,"(?i)(powershell|pwsh)\.exe$") AND match(CommandLine,"(?i)\s-e(nc[a-z]*|c)?\s+[A-Za-z0-9+/=]{8,}")
| table _time, host, User, ParentImage, Image, CommandLine
```

Notes:
- Sysmon is indexed as raw XML (`renderXml = true`), and Splunk did not extract fields such as `Image` and `CommandLine` on its own. I used `rex` to pull them out of the raw event. The Splunk Add-on for Sysmon would do this automatically.
- The `where` line keeps only PowerShell with `-e`, `-ec`, `-enc` or `-EncodedCommand` followed by base64-like text.

## Alert configuration
- Scheduled, cron `*/5 * * * *`
- Time range: last 15 minutes
- Trigger when number of results > 0
- Throttle: 15 minutes
- Action: Add to Triggered Alerts

## Result
The search returned one event: `powershell.exe` on PC01 run by `LAB\CloudS` with `-NoProfile -EncodedCommand`. The alert triggered at HH:MM UTC.

<img width="1440" height="840" alt="image" src="https://github.com/user-attachments/assets/6a0c1615-30d0-4f57-9e2d-6b449e60b424" /> 

## How an analyst would triage this
- Decode the command to see what it does:
  ```powershell
  [Text.Encoding]::Unicode.GetString([Convert]::FromBase64String("dwBoAG8AYQBtAGkA"))
  ```
- Check the parent process. PowerShell started by Word or a browser is far more suspicious than one started from an admin console.
- Check the user and host, and what the process did next (network connections, child processes).
- Rule out legitimate causes: some management and deployment tools use encoded commands.

## Limitations
- It only catches the `-EncodedCommand` style. Other obfuscation and download cradles would need separate detections.
- It relies on Sysmon's XML format and on `rex` patterns that could break if the format changes.
- Legitimate tools can match, so a baseline of known sources would reduce noise.
- It only covers hosts that send Sysmon logs.

## References
- MITRE ATT&CK T1059.001: https://attack.mitre.org/techniques/T1059/001/
- MITRE ATT&CK T1027: https://attack.mitre.org/techniques/T1027/
- SwiftOnSecurity sysmon-config
