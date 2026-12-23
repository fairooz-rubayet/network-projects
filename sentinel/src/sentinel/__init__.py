"""sentinel: security log analysis and attack-pattern detection.

Quick start::

    from sentinel import build_report, parse_lines

    events, malformed = parse_lines(open("auth.log"), year=2026)
    report = build_report(events, malformed)   # findings: brute force, ...
"""
from .detectors import build_report, detect_all, format_report
from .parsers import Event, parse_auth_line, parse_json_line, parse_lines

__version__ = "0.1.0"

__all__ = [
    "Event",
    "parse_auth_line",
    "parse_json_line",
    "parse_lines",
    "detect_all",
    "build_report",
    "format_report",
    "__version__",
]
