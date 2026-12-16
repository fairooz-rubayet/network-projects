"""Normalisation of syslog auth lines and JSON log lines into Events.

Syslog timestamps carry no year or timezone; the year is a parameter
(default 2026) and times are interpreted as UTC.  That assumption is
documented wherever timestamps are compared, and is consistent within
a single log file (all detectors are relative-time based).
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Dict, List, Optional, Tuple

_MONTHS = {m: i + 1 for i, m in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"])}
_TS_RE = re.compile(r"^([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})\s+(\S+)\s+(.*)$")
_FAILED_RE = re.compile(r"Failed password for (?:invalid user )?(\S+) from (\S+) port \d+")
_ACCEPTED_RE = re.compile(r"Accepted (?:password|publickey) for (\S+) from (\S+)")
_INVALID_RE = re.compile(r"Invalid user (\S+) from (\S+)")
_SUDO_RE = re.compile(r"sudo:\s*(\S+)\s*:.*COMMAND=(.*)$")
_USERADD_RE = re.compile(r"new user: name=([A-Za-z0-9_.\-]+)")
_SU_RE = re.compile(r"\bsu: \(to (\S+)\) (\S+) on")


@dataclass
class Event:
    ts: Optional[float]
    ts_raw: str
    source: str          # "auth" | "json"
    type: str            # normalized event type
    user: Optional[str] = None
    src_ip: Optional[str] = None
    message: str = ""
    raw: str = ""
    fields: Dict = field(default_factory=dict)


def parse_auth_line(line: str, year: int = 2026) -> Optional[Event]:
    m = _TS_RE.match(line)
    if not m:
        return None
    mon_s, day, hh, mm, ss, _host, rest = m.groups()
    try:
        ts = datetime(year, _MONTHS[mon_s], int(day), int(hh), int(mm), int(ss),
                      tzinfo=timezone.utc).timestamp()
    except (KeyError, ValueError):
        return None
    ev = Event(ts=ts, ts_raw=line[:15], source="auth", type="other",
               message=rest, raw=line)
    fm = _FAILED_RE.search(rest)
    if fm:
        ev.type, ev.user, ev.src_ip = "ssh_failed", fm.group(1), fm.group(2)
        return ev
    am = _ACCEPTED_RE.search(rest)
    if am:
        ev.type, ev.user, ev.src_ip = "login_success", am.group(1), am.group(2)
        return ev
    im = _INVALID_RE.search(rest)
    if im:
        ev.type, ev.user, ev.src_ip = "ssh_invalid_user", im.group(1), im.group(2)
        return ev
    sm = _SUDO_RE.search(rest)
    if sm:
        ev.type, ev.user = "sudo_command", sm.group(1)
        ev.fields["command"] = sm.group(2).strip()
        ev.message = sm.group(2).strip()
        return ev
    um = _USERADD_RE.search(rest)
    if um:
        ev.type, ev.user = "user_created", um.group(1)
        return ev
    sum_ = _SU_RE.search(rest)
    if sum_:
        ev.type, ev.user = "su", sum_.group(2)
        ev.fields["target_user"] = sum_.group(1)
        return ev
    return ev


def _json_ts(value) -> Optional[float]:
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, str):
        try:
            return datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()
        except ValueError:
            return None
    return None


def parse_json_line(line: str) -> Optional[Event]:
    try:
        obj = json.loads(line)
    except (ValueError, TypeError):
        return None
    if not isinstance(obj, dict):
        return None
    ts = None
    for key in ("ts", "timestamp", "time", "@timestamp"):
        if key in obj:
            ts = _json_ts(obj[key])
            break
    message = str(obj.get("message") or obj.get("msg") or "")
    raw_type = str(obj.get("type") or obj.get("event") or obj.get("action") or "").lower()
    lowered = (raw_type + " " + message).lower()
    if "fail" in lowered or "invalid" in lowered or "denied" in lowered:
        etype = "login_failed"
    elif "success" in lowered or "accepted" in lowered or "login" in lowered:
        etype = "login_success"
    elif "sudo" in lowered:
        etype = "sudo_command"
    else:
        etype = raw_type or "json"
    user = None
    for key in ("user", "username", "src_user", "account"):
        if obj.get(key):
            user = str(obj[key])
            break
    src_ip = None
    for key in ("src_ip", "source_ip", "client_ip", "remote_addr", "ip"):
        if obj.get(key):
            src_ip = str(obj[key])
            break
    return Event(ts=ts, ts_raw=str(obj.get("ts", "")), source="json", type=etype,
                 user=user, src_ip=src_ip, message=message, raw=line, fields=obj)


def parse_lines(lines, year: int = 2026) -> Tuple[List[Event], int]:
    """Parse mixed auth/JSON lines; returns (events, malformed_count)."""
    events: List[Event] = []
    malformed = 0
    for line in lines:
        stripped = line.strip()
        if not stripped:
            continue
        ev = None
        if stripped.startswith("{"):
            ev = parse_json_line(stripped)
        else:
            ev = parse_auth_line(stripped, year=year)
            if ev is None:
                ev = parse_json_line(stripped)
        if ev is None:
            malformed += 1
        else:
            events.append(ev)
    return events, malformed
