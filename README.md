# Home-SOC-Lab

## Detections

| # | Detection | Event IDs | MITRE ATT&CK | Write-up |
|---|-----------|-----------|--------------|----------|
| 1 | Multiple failed logons from one source | 4625 | T1110 | [failed-logons](03-detections/failed-logons.md) |
| 2 | Successful logon after multiple failures | 4625, 4624 | T1110.001, T1078 | [success-after-failures](03-detections/success-after-failures.md) |
| 3 | Account lockout | 4740 | T1110 | [account-lockout](03-detections/account-lockout.md) |
| 4 | Privileged group change | 4728, 4732, 4756 | T1098 | [privileged-group-change](03-detections/privileged-group-change.md) |
