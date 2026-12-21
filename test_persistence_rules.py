"""LDE-011/LDE-012 fire on persistence commands, not on routine sudo.

Reads the rule files directly so the test runs from the repository root
without installing the package:  python -m pytest test_persistence_rules.py
"""
import re
from pathlib import Path

ROOT = Path(__file__).parent

def rule_pattern(filename):
    text = (ROOT / filename).read_text(encoding="utf-8")
    match = re.search(r"command\|re:\s*'(.*)'", text)
    assert match, f"{filename}: no command|re pattern found"
    return text, re.compile(match.group(1))

def test_cron_rule_matches_persistence_commands():
    text, pattern = rule_pattern("011-cron-persistence.yml")
    assert "id: LDE-011" in text and "T1053.003" in text
    assert pattern.search("/usr/bin/crontab -e")
    assert pattern.search("/bin/sh -c echo x > /etc/cron.d/update")
    assert pattern.search("cp job /var/spool/cron/crontabs/root")

def test_systemd_rule_matches_persistence_commands():
    text, pattern = rule_pattern("012-systemd-service-persistence.yml")
    assert "id: LDE-012" in text and "T1543.002" in text
    assert pattern.search("/usr/bin/systemctl enable updater.service")
    assert pattern.search("cp updater.service /etc/systemd/system/")

def test_routine_sudo_does_not_match():
    for filename in ("011-cron-persistence.yml", "012-systemd-service-persistence.yml"):
        _, pattern = rule_pattern(filename)
        assert not pattern.search("/usr/bin/systemctl status ssh")
        assert not pattern.search("/usr/bin/journalctl -u cron")
        assert not pattern.search("/usr/bin/apt update")
