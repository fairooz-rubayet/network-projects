"""Detectors over normalized events + report assembly.

All detectors are sliding-window based and deterministic.  Findings
are plain dicts (JSON-ready) with a ``type``, ``severity`` and the
evidence window that triggered them.
"""
from __future__ import annotations

from collections import Counter, defaultdict
from typing import Dict, List, Optional, Sequence

from .parsers import Event

FAILURE_TYPES = ("ssh_failed", "ssh_invalid_user", "login_failed")
SENSITIVE_SUDO = ("visudo", "passwd", "useradd", "usermod", "iptables",
                  "nft", "systemctl", "shutdown", "reboot", "/etc/shadow",
                  "chmod", "chown")


def _timed(events: Sequence[Event]) -> List[Event]:
    return sorted((e for e in events if e.ts is not None), key=lambda e: e.ts)


def _best_window(times: List[float], window_s: float):
    """(count, start_idx) of the densest window of the given width."""
    best_count, best_i = 0, 0
    j = 0
    for i, t in enumerate(times):
        while times[j] < t - window_s:
            j += 1
        if i - j + 1 > best_count:
            best_count, best_i = i - j + 1, j
    return best_count, best_i, j


def brute_force(events, threshold: int = 5, window_s: float = 600.0) -> List[Dict]:
    groups: Dict[tuple, List[Event]] = defaultdict(list)
    for e in _timed(events):
        if e.type in FAILURE_TYPES:
            groups[(e.user or "*", e.src_ip or "*")].append(e)
    findings = []
    for (user, ip), evs in sorted(groups.items()):
        times = [e.ts for e in evs]
        count, start, end = _best_window(times, window_s)
        if count >= threshold:
            findings.append({
                "type": "brute_force", "severity": "high", "user": user, "src_ip": ip,
                "count": count, "threshold": threshold, "window_s": window_s,
                "first_ts": times[start], "last_ts": times[end],
            })
    return findings


def credential_stuffing(events, threshold: int = 5, window_s: float = 600.0) -> List[Dict]:
    by_ip: Dict[str, List[Event]] = defaultdict(list)
    for e in _timed(events):
        if e.type in FAILURE_TYPES and e.src_ip:
            by_ip[e.src_ip].append(e)
    findings = []
    for ip, evs in sorted(by_ip.items()):
        users = []
        stamps = []
        for e in evs:
            users.append(e.user or "*")
            stamps.append(e.ts)
        # densest window by distinct users: scan windows anchored at each event
        best_users, best_range = set(), (None, None)
        for i, t in enumerate(stamps):
            window_users = {users[k] for k in range(i, len(stamps)) if stamps[k] <= t + window_s}
            if len(window_users) > len(best_users):
                best_users = window_users
                best_range = (t, t + window_s)
        if len(best_users) >= threshold:
            findings.append({
                "type": "credential_stuffing", "severity": "high", "src_ip": ip,
                "distinct_users": sorted(best_users), "count": len(best_users),
                "threshold": threshold, "window_s": window_s,
                "first_ts": best_range[0], "last_ts": best_range[1],
            })
    return findings


def success_after_failures(events, min_failures: int = 3, window_s: float = 3600.0) -> List[Dict]:
    timed = _timed(events)
    failures_by_user: Dict[str, List[float]] = defaultdict(list)
    for e in timed:
        if e.type in FAILURE_TYPES and e.user:
            failures_by_user[e.user].append(e.ts)
    findings = []
    for e in timed:
        if e.type != "login_success" or not e.user:
            continue
        prior = [t for t in failures_by_user.get(e.user, [])
                 if e.ts - window_s <= t < e.ts]
        if len(prior) >= min_failures:
            findings.append({
                "type": "success_after_failures", "severity": "medium",
                "user": e.user, "src_ip": e.src_ip,
                "prior_failures": len(prior), "ts": e.ts, "window_s": window_s,
            })
    return findings


def rapid_ip_change(events, window_s: float = 120.0) -> List[Dict]:
    by_user: Dict[str, List[Event]] = defaultdict(list)
    for e in _timed(events):
        if e.type == "login_success" and e.user and e.src_ip:
            by_user[e.user].append(e)
    findings = []
    for user, evs in sorted(by_user.items()):
        for prev, cur in zip(evs, evs[1:]):
            if prev.src_ip != cur.src_ip and cur.ts - prev.ts <= window_s:
                findings.append({
                    "type": "rapid_ip_change", "severity": "medium", "user": user,
                    "from_ip": prev.src_ip, "to_ip": cur.src_ip,
                    "ts": cur.ts, "previous_ts": prev.ts,
                })
                break
    return findings


def sudo_abuse(events, sensitive=SENSITIVE_SUDO) -> List[Dict]:
    findings = []
    for e in _timed(events):
        if e.type != "sudo_command":
            continue
        command = str(e.fields.get("command") or e.message)
        if any(s in command for s in sensitive):
            findings.append({
                "type": "sudo_abuse", "severity": "medium", "user": e.user,
                "command": command, "ts": e.ts,
            })
    return findings


def detect_all(events, threshold: int = 5, window_s: float = 600.0) -> List[Dict]:
    findings: List[Dict] = []
    findings.extend(brute_force(events, threshold, window_s))
    findings.extend(credential_stuffing(events, threshold, window_s))
    findings.extend(success_after_failures(events))
    findings.extend(rapid_ip_change(events))
    findings.extend(sudo_abuse(events))
    severity_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    findings.sort(key=lambda f: (severity_rank.get(f["severity"], 9), f["type"]))
    return findings


def build_report(events, malformed: int, year: int = 2026) -> Dict:
    counts = Counter(e.type for e in events)
    return {
        "year_assumed": year,
        "summary": {
            "events": len(events),
            "malformed_lines": malformed,
            "by_type": dict(sorted(counts.items())),
        },
        "findings": detect_all(events),
    }


def format_report(report: Dict) -> str:
    s = report["summary"]
    lines = [
        "sentinel report (year assumed %d)" % report["year_assumed"],
        "events: %d  malformed: %d" % (s["events"], s["malformed_lines"]),
        "by type: %s" % (", ".join("%s=%d" % kv for kv in s["by_type"].items()) or "none"),
        "findings: %d" % len(report["findings"]),
    ]
    for f in report["findings"]:
        detail = {k: v for k, v in f.items() if k not in ("type", "severity")}
        lines.append("  [%s] %s %s" % (f["severity"], f["type"], detail))
    return "\n".join(lines)
