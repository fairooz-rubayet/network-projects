"""Command-line interface: ``sentinel``.

Usage:
    sentinel analyze LOGFILE [--year 2026] [--json report.json]
    sentinel demo
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Optional, Sequence

from .detectors import build_report, format_report
from .parsers import parse_lines


def _cmd_analyze(args) -> int:
    lines = Path(args.logfile).read_text(encoding="utf-8", errors="replace").splitlines()
    events, malformed = parse_lines(lines, year=args.year)
    report = build_report(events, malformed, year=args.year)
    if args.json:
        Path(args.json).write_text(json.dumps(report, indent=2), encoding="utf-8")
        print("json report: %s" % args.json)
    print(format_report(report))
    return 0


def _cmd_demo() -> int:
    print("sentinel demo (synthetic auth log)")
    print("-" * 64)
    lines = []
    for minute in range(6):
        lines.append(
            "Dec 16 10:0%d:00 web01 sshd[811]: Failed password for alice "
            "from 203.0.113.9 port 5100%d" % (minute, minute))
    for i, user in enumerate(["bob", "carol", "dave", "erin", "frank"]):
        lines.append(
            "Dec 16 10:1%d:05 web01 sshd[811]: Failed password for %s "
            "from 198.51.100.7 port 5200%d" % (i, user, i))
    lines.append("Dec 16 10:20:00 web01 sshd[900]: Accepted password for bob from 192.0.2.5 port 53000")
    lines.append("Dec 16 10:21:00 web01 sshd[901]: Accepted password for bob from 192.0.2.99 port 53001")
    lines.append("Dec 16 10:25:00 web01 sudo: alice : TTY=pts/0 ; PWD=/home/alice ; "
                 "USER=root ; COMMAND=/usr/bin/visudo")
    lines.append("this line is not a log line at all")
    events, malformed = parse_lines(lines, year=2026)
    report = build_report(events, malformed, year=2026)
    print(format_report(report))
    types = {f["type"] for f in report["findings"]}
    assert "brute_force" in types
    assert "credential_stuffing" in types
    assert "sudo_abuse" in types
    assert "rapid_ip_change" in types
    print("demo OK: attack patterns detected in synthetic log")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="sentinel", description="Security log analyzer")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("demo", help="synthetic attack log walkthrough")
    p_an = sub.add_parser("analyze", help="analyze an auth/JSON log file")
    p_an.add_argument("logfile")
    p_an.add_argument("--year", type=int, default=2026,
                      help="year assumed for syslog timestamps (UTC)")
    p_an.add_argument("--json", default=None, help="also write the JSON report here")
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "demo":
        return _cmd_demo()
    return _cmd_analyze(args)


if __name__ == "__main__":
    sys.exit(main())
