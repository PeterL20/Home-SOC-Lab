# Detection: Successful Logon After Multiple Failures #

## Objective ##
Detect an account that fails to log on several times and then succeeds from the same source. This can mean a password-guessing attempt that worked.

## MITRE ATT&CK ##
- T1110.001 – Brute Force: Password Guessing
- T1078 – Valid Accounts

## Data source ##
Windows Security log from DC01, indexed in `wineventlog`:
- **4625** – failed logon
- **4624** – successful logon (Logon_Type 3, network)

## Simulation ##
From PC01 I ran 8 wrong-password attempts against the DC, then logged on successfully as the same user:

```powershell
1..8 | ForEach-Object { net use \\10.10.10.10\IPC$ /user:LAB\jsmith "WrongPass$_" 2>$null }
net use \\10.10.10.10\IPC$ /user:LAB\jsmith *
net use \\10.10.10.10\IPC$ /delete
```

## Detection search ##
```spl
index=wineventlog (EventCode="4625" OR EventCode="4624")
| eval target_user=mvindex(Account_Name,-1)
| where target_user!="-" AND NOT like(target_user,"%$")
| stats count(eval(EventCode="4625")) AS failures,
        count(eval(EventCode="4624")) AS successes,
        max(eval(if(EventCode="4625",_time,null()))) AS last_fail,
        max(eval(if(EventCode="4624",_time,null()))) AS last_success
        BY target_user, Source_Network_Address
| where failures>=5 AND last_success>last_fail
| eval last_fail=strftime(last_fail,"%F %T"), last_success=strftime(last_success,"%F %T")
```

How it works:
- `mvindex(Account_Name,-1)` takes the target account, because these events contain two Account_Name values (subject and target).
- The `where` line removes `-` and computer accounts (names ending in `$`).
- `stats` counts failures and successes per user and source IP, and records the latest time of each.
- The final `where` keeps only users with 5 or more failures **and** a success after the last failure.

## Result
The search returned one row: `jsmith` from `10.10.10.20`, 18 failures, 3 successes, last failure 09:21:22 and last success 09:21:55 (UTC).

<img width="1683" height="573" alt="image" src="https://github.com/user-attachments/assets/d1c89415-d90d-4c79-ba1d-df6014a7c548" />

The event timeline shows the sequence: failures, then a success.

<img width="1674" height="899" alt="image" src="https://github.com/user-attachments/assets/89d7e4b3-6e40-4077-a6f1-7c4d20db4156" />


## What I learned ##
- **Ingestion lag.** The first time I ran the search it returned nothing. The success event had not reached Splunk yet. Once the forwarder caught up, the same search worked. Detections can miss a pattern until late events arrive, so I should allow for delay when choosing time windows.
- **Order matters.** A success *before* the failures did not match, because the search compares `last_success` to `last_fail`. This is the intended behaviour.
- **Time zone.** Splunk displays UTC here, so times are 11 hours behind Sydney time.

## Limitations and tuning ##
- The search counts all failures in the window, including ones before an earlier success. A more precise version would count only the failures immediately before each success, for example with `streamstats`.
- A user who mistypes their password a few times and then gets it right will match. Raising the threshold, ignoring known service accounts, or focusing on privileged accounts would reduce this.
- It only covers network logons seen by the DC. Other logon types and sources would need their own checks.

## References ##
- MITRE ATT&CK T1110.001: https://attack.mitre.org/techniques/T1110/001/
- Microsoft: 4624 and 4625 event documentation
