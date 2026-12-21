# Persistence rules LDE-011 and LDE-012

Two rules added after LDE-010 (`authorized_keys`): the other two places a
Linux intruder commonly plants a way back in.

| Rule | Watches for | ATT&CK |
|---|---|---|
| LDE-011 | `crontab` edits and writes to `/etc/cron*` or `/var/spool/cron` via sudo | T1053.003 Scheduled Task/Job: Cron |
| LDE-012 | `systemctl enable/link` and writes to systemd unit directories via sudo | T1543.002 Create or Modify System Process: Systemd Service |

## Triage checklist

1. Match the command to an approved change ticket and a known admin.
2. Read the actual job or unit before it runs: cron line / `ExecStart`
   path, owner, and whether the binary lives in a writable directory
   (`/tmp`, `/dev/shm`, a home directory) -- that combination is rarely
   legitimate.
3. Check what happened just before: a new account (LDE-006), an admin
   group change (LDE-007) or a brute-force success (LDE-003) in the same
   hour turns a config change into an incident.
4. Preserve the file and its timestamps before removing anything.

## False positives

Package installs and configuration management (Ansible, Puppet) enable
services and drop cron files routinely. Tune by allow-listing the
automation account or the package name in the command, rather than
lowering the level: the same command from an interactive admin session
outside a change window is exactly what this rule exists to catch.
