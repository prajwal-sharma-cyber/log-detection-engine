"""Parser for Windows Security events exported as JSON.

Windows does not write auth.log. When events are exported from Event Viewer
(or forwarded by a collector) as JSON, this module normalises the IDs a SOC
cares about most into the same shape the detection rules reason over:

    4624  successful logon
    4625  failed logon
    4720  user account created
    4732  member added to a security-enabled local group
    4740  user account locked out

Input is a JSON list of objects (or one object per line) with EventID and,
where present, TimeCreated, TargetUserName, IpAddress, LogonType and
WorkstationName. Unknown event IDs are reported, not guessed at.
"""
from __future__ import annotations

import json
import sys

EVENT_NAMES = {
    4624: "logon_success",
    4625: "logon_failure",
    4720: "account_created",
    4732: "group_member_added",
    4740: "account_lockout",
}

# LogonType 3 = network, 10 = remote interactive (RDP). Both deserve a
# second look when the source address is unexpected.
REMOTE_LOGON_TYPES = {3, 10}


def normalise_event(raw: dict) -> dict | None:
    """Return a normalised event, or None for an unhandled EventID."""
    try:
        event_id = int(raw.get("EventID"))
    except (TypeError, ValueError):
        return None
    name = EVENT_NAMES.get(event_id)
    if name is None:
        return None
    logon_type = raw.get("LogonType")
    try:
        logon_type = int(logon_type) if logon_type is not None else None
    except (TypeError, ValueError):
        logon_type = None
    return {
        "event": name,
        "event_id": event_id,
        "timestamp": raw.get("TimeCreated", ""),
        "user": raw.get("TargetUserName") or raw.get("SubjectUserName") or "unknown",
        "source_ip": raw.get("IpAddress") or "-",
        "workstation": raw.get("WorkstationName") or "",
        "logon_type": logon_type,
        "remote_logon": logon_type in REMOTE_LOGON_TYPES,
    }


def parse_windows_json(text: str) -> tuple[list[dict], list[str]]:
    """Parse a JSON array or JSON-lines export. Returns (events, problems)."""
    text = text.strip()
    if not text:
        return [], ["empty input"]
    try:
        parsed = json.loads(text)
        rows = parsed if isinstance(parsed, list) else [parsed]
    except json.JSONDecodeError:
        rows, problems = [], []
        for lineno, line in enumerate(text.splitlines(), start=1):
            line = line.strip()
            if not line:
                continue
            try:
                rows.append(json.loads(line))
            except json.JSONDecodeError:
                problems.append(f"line {lineno}: not valid JSON, skipped")
        return _normalise_rows(rows, problems)
    return _normalise_rows(rows, [])


def _normalise_rows(rows: list, problems: list[str]) -> tuple[list[dict], list[str]]:
    events = []
    for row in rows:
        if not isinstance(row, dict):
            problems.append("skipped a non-object entry")
            continue
        event = normalise_event(row)
        if event is None:
            problems.append(f"unhandled EventID: {row.get('EventID')!r}")
            continue
        events.append(event)
    return events, problems


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print("usage: python src/windows_events.py events.json", file=sys.stderr)
        return 2
    with open(argv[1], encoding="utf-8-sig") as fh:
        events, problems = parse_windows_json(fh.read())
    for problem in problems:
        print(problem, file=sys.stderr)
    print(json.dumps(events, indent=2))
    return 0 if events else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
