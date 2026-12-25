# Windows Security events (JSON)

The Linux rules read `auth.log`; Windows estates export Security events as
JSON instead. `src/windows_events.py` normalises the five IDs that matter
most for account attacks:

| EventID | Meaning | Why it matters |
| --- | --- | --- |
| 4624 | Successful logon | Baseline, and the success after failures |
| 4625 | Failed logon | Brute force / password spraying signal |
| 4720 | Account created | Rogue admin accounts start here |
| 4732 | Added to local group | Privilege escalation, e.g. into Administrators |
| 4740 | Account locked out | Often the visible end of a spraying run |

```bash
python src/windows_events.py data/sample_windows_events.json
```

`LogonType` 3 (network) and 10 (RDP) are flagged as `remote_logon`, because
the same failure count means something different from the LAN than at the
keyboard. Unknown EventIDs and malformed lines are reported on stderr rather
than guessed at. All sample addresses use the RFC 5737 documentation range.
