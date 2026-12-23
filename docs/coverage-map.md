# Detection coverage map

All 12 rules mapped to MITRE ATT&CK. Coverage is deliberately deep on **Credential Access** and **Persistence** for Linux SSH hosts — the two tactics this log source can actually see — rather than pretending to cover everything.

| Rule | Detection | Technique | Tactic | Severity |
|---|---|---|---|---|
| LDE-001 | SSH brute force | T1110.001 Password Guessing | Credential Access | High |
| LDE-002 | SSH password spraying | T1110.003 Password Spraying | Credential Access | High |
| LDE-003 | SSH login succeeded after brute force | T1078 Valid Accounts | Persistence | Critical |
| LDE-004 | Username enumeration over SSH | T1110.001 Password Guessing | Credential Access | Medium |
| LDE-005 | Direct root login over SSH | T1078.003 Local Accounts | Persistence | High |
| LDE-006 | New local user account created | T1136.001 Create Account: Local | Persistence | Medium |
| LDE-007 | User added to administrative group | T1098 Account Manipulation | Persistence | High |
| LDE-008 | Suspicious command run with sudo | T1059.004 Unix Shell | Execution | High |
| LDE-009 | Repeated sudo authentication failures | T1548.003 Sudo and Sudo Caching | Privilege Escalation | Medium |
| LDE-010 | authorized_keys persistence | T1098.004 SSH Authorized Keys | Persistence | High |
| LDE-011 | Cron persistence | T1053.003 Cron | Persistence | High |
| LDE-012 | Systemd service persistence | T1543.002 Systemd Service | Persistence | High |

## Coverage by tactic

| Tactic | Rules | Notes |
|---|---|---|
| Credential Access | LDE-001, 002, 004 | Guessing, spraying, enumeration |
| Persistence | LDE-003, 005, 006, 007, 010, 011, 012 | Valid accounts, new accounts, keys, cron, systemd |
| Privilege Escalation | LDE-009 (+007) | Sudo abuse path |
| Execution | LDE-008 | Suspicious sudo commands |

## Honest gaps
No coverage yet for: Discovery, Lateral Movement, Exfiltration, or Windows event sources. Next rules planned: Windows 4625/4720 equivalents and outbound-connection anomalies. A coverage map should show gaps, not hide them.

## Tuning notes
Threshold rules group by source IP with sliding windows; spraying counts *distinct* users so lockout-dodging is caught. See [persistence-rules.md](persistence-rules.md) and [writing-rules.md](writing-rules.md).
