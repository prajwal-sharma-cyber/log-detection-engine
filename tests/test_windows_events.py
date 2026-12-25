import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from windows_events import normalise_event, parse_windows_json


def test_failed_logon_is_normalised():
    event = normalise_event({"EventID": 4625, "TargetUserName": "alice",
                             "IpAddress": "192.0.2.44", "LogonType": 3})
    assert event["event"] == "logon_failure"
    assert event["remote_logon"] is True


def test_account_creation_and_lockout_map_to_names():
    assert normalise_event({"EventID": 4720})["event"] == "account_created"
    assert normalise_event({"EventID": 4740})["event"] == "account_lockout"


def test_unknown_event_id_is_not_guessed():
    assert normalise_event({"EventID": 9999}) is None
    assert normalise_event({}) is None


def test_json_array_and_json_lines_both_parse():
    array = '[{"EventID": 4624, "TargetUserName": "bob", "LogonType": 2}]'
    lines = '{"EventID": 4624}\n{"EventID": 4625}\n'
    assert len(parse_windows_json(array)[0]) == 1
    assert len(parse_windows_json(lines)[0]) == 2


def test_bad_lines_and_ids_are_reported():
    events, problems = parse_windows_json('{"EventID": 4625}\nnot json\n{"EventID": 1234}\n')
    assert len(events) == 1
    assert len(problems) == 2
