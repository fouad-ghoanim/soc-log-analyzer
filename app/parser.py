"""Module 1 - Log Parser.

Turns raw Linux auth.log / syslog lines into structured security events using
regular expressions (as described in the project report, section 2.2.2).
"""
from __future__ import annotations

import re
from datetime import datetime

MONTHS = {m: i for i, m in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], 1)}

# "Mar  3 10:15:22 web01 sshd[1234]: message"
SYSLOG_RE = re.compile(
    r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+(?P<proc>[\w\-./]+)(?:\[(?P<pid>\d+)\])?:\s+(?P<msg>.*)$")
# "2026-03-03T10:15:22+00:00 web01 sshd[1234]: message"
ISO_RE = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2})(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?\s+"
    r"(?P<host>\S+)\s+(?P<proc>[\w\-./]+)(?:\[(?P<pid>\d+)\])?:\s+(?P<msg>.*)$")

IP = r"(?P<ip>(?:\d{1,3}\.){3}\d{1,3}|[0-9a-fA-F:]{3,39})"

# (event_type, compiled regex) - first match wins.
MESSAGE_RULES = [
    ("FAILED_LOGIN", re.compile(
        rf"Failed (?P<method>[\w-]+) for (?P<invalid>invalid user )?(?P<user>\S+) from {IP} port (?P<port>\d+)")),
    ("LOGIN_SUCCESS", re.compile(
        rf"Accepted (?P<method>[\w-]+) for (?P<user>\S+) from {IP} port (?P<port>\d+)")),
    ("INVALID_USER", re.compile(rf"Invalid user (?P<user>\S*) from {IP}")),
    ("SUDO_DENIED", re.compile(r"(?P<user>\S+)\s*: (?:user NOT in sudoers|\d+ incorrect password attempts?)")),
    ("SUDO_COMMAND", re.compile(
        r"(?P<user>\S+)\s*: (?:TTY=\S+ ; )?(?:PWD=\S+ ; )?USER=(?P<target>\S+) ; COMMAND=(?P<command>.*)$")),
    ("SU_FAILED", re.compile(r"FAILED SU \(to (?P<target>\S+)\) (?P<user>\S+) on")),
    ("SU_SUCCESS", re.compile(r"(?:Successful su for (?P<target>\S+) by (?P<user>\S+))")),
    ("USER_ADDED", re.compile(r"new user: name=(?P<user>[^,\s]+)")),
    ("GROUP_MODIFIED", re.compile(r"add '(?P<user>[^']+)' to (?:shadow )?group '(?P<group>[^']+)'")),
]


def _timestamp(m: re.Match, year: int) -> datetime | None:
    try:
        if "ts" in m.groupdict():
            return datetime.fromisoformat(m.group("ts").replace(" ", "T"))
        h, mi, s = (int(x) for x in m.group("time").split(":"))
        return datetime(year, MONTHS[m.group("mon")], int(m.group("day")), h, mi, s)
    except (ValueError, KeyError):
        return None


def parse_line(line: str, line_no: int, year: int) -> dict | None:
    line = line.rstrip("\r\n")
    m = SYSLOG_RE.match(line) or ISO_RE.match(line)
    if not m:
        return None
    ts = _timestamp(m, year)
    if ts is None:
        return None
    msg = m.group("msg")
    for event_type, rx in MESSAGE_RULES:
        em = rx.search(msg)
        if em:
            d = em.groupdict()
            return {
                "line_no": line_no,
                "timestamp": ts,
                "host": m.group("host"),
                "process": m.group("proc"),
                "event_type": event_type,
                "user": d.get("user"),
                "ip": d.get("ip"),
                "target": d.get("target"),
                "command": d.get("command"),
                "group": d.get("group"),
                "invalid_user": bool(d.get("invalid")) or event_type == "INVALID_USER",
                "raw": line[:500],
            }
    return None


def parse_log(text: str, year: int | None = None) -> tuple[list[dict], int]:
    """Parse a whole log. Returns (events, total_non_empty_lines)."""
    year = year or datetime.now().year
    events, total = [], 0
    for i, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        total += 1
        ev = parse_line(line, i, year)
        if ev:
            events.append(ev)
    return events, total
