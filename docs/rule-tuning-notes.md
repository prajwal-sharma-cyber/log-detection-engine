# Rule tuning notes

Practical notes from running the bundled rules against the synthetic `auth.log`:

- **Brute force (LDE-001) vs password spraying (LDE-002):** grouping by
  `src_ip + user` catches focused guessing; grouping by `src_ip` with a
  distinct-user count catches spraying. Keep both — they describe different
  attacker behaviour and different responses.
- **Success after failures (LDE-003)** is the highest-value alert in the pack.
  Tune the failure count down (e.g. 3) for admin accounts, up for noisy
  service accounts, rather than disabling the rule.
- **Sudo rules (LDE-008/009/010)** generate the most false positives during
  legitimate administration. Allow-list by change window or ticket ID in a
  real SIEM instead of weakening the command patterns.
- Always check whether an alerting source IP is a NAT gateway or jump host
  before blocking it — one address may represent many users.
