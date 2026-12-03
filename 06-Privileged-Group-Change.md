# Detection: Privileged Group Change #

## Objective ##
Alert when someone is added to a privileged Active Directory group such as Domain Admins. A new admin is a common way for an attacker to keep access.

## MITRE ATT&CK ##
- T1098 – Account Manipulation
- T1136.002 – Create Account: Domain Account (when paired with account creation)

## Data source ##
Security events on DC01, indexed in `wineventlog`:
- **4728** – member added to a security-enabled global group
- **4732** – member added to a security-enabled local group
- **4756** – member added to a security-enabled universal group
- **4720** – user account created

## Simulation ##
On DC01 I created a throwaway account and added it to Domain Admins:

```powershell
New-ADUser -Name "temp.admin" -SamAccountName temp.admin -AccountPassword (Read-Host -AsSecureString "Password") -Enabled $true
Add-ADGroupMember -Identity "Domain Admins" -Members temp.admin
```
I removed the account afterwards.

## Detection search ##
```spl
index=wineventlog (EventCode=4728 OR EventCode=4732 OR EventCode=4756)
| eval changed_by=mvindex(Account_Name,0), member_added=mvindex(Account_Name,-1)
| search Group_Name IN ("Domain Admins","Enterprise Admins","Schema Admins","Administrators","Account Operators","Backup Operators")
| table _time, EventCode, Group_Name, changed_by, member_added
```
- These events hold two Account_Name values: the account that made the change (first) and the member added (last).
- The `search` line limits alerts to privileged groups, so ordinary group changes don't create noise.

## Alert configuration ##
- Scheduled, cron `*/5 * * * *`
- Time range: last 15 minutes
- Trigger when number of results > 0
- Throttle: 15 minutes
- Severity: High
- Action: Add to Triggered Alerts

## Result ##
The search returned `Administrator` adding `temp.admin` to `Domain Admins`. The alert triggered at HH:MM UTC.

<img width="1568" height="500" alt="image" src="https://github.com/user-attachments/assets/a544d4c2-8a7b-4bf4-b549-14b756bdd7d1" />

<img width="1681" height="321" alt="image" src="https://github.com/user-attachments/assets/b299290c-ecc8-468d-929f-4aa8e421f049" />

## How an analyst would triage this ##
- Was the change expected? Check for a change ticket or request.
- Who made it? A normal admin during business hours is different from an unusual account at night.
- Was the member a brand-new account? An account created (4720) and added to an admin group within minutes is a classic persistence pattern.
- What did the new admin do next? Look for logons and further changes from that account.

## Limitations ##
- The group list is hard-coded, so any custom privileged group needs adding.
- Legitimate admin work will also trigger it, so it relies on someone checking whether the change was approved.
- It does not cover changes made some other way, such as nested groups or direct permission changes.
- The member is shown as a distinguished name, which would need parsing for neat reporting.

## References ##
- MITRE ATT&CK T1098: https://attack.mitre.org/techniques/T1098/
- Microsoft: Events 4728, 4732 and 4756 documentation
