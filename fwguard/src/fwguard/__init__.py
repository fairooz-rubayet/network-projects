"""fwguard: firewall rule parsing, first-match evaluation, and auditing.

Quick start::

    from fwguard import Packet, analyze, evaluate, parse_rules_text

    rules = parse_rules_text("allow tcp from 10.0.0.0/24 to any port 443\\n")
    verdict, idx = evaluate(rules, Packet("10.0.0.9", "203.0.113.5", "tcp", dport=443))
"""
from .core import (
    Packet,
    Rule,
    RuleParseError,
    analyze,
    covers,
    evaluate,
    parse_rule_line,
    parse_rules_text,
    rule_from_dict,
    rule_matches,
)

__version__ = "0.1.0"

__all__ = [
    "Packet",
    "Rule",
    "RuleParseError",
    "parse_rule_line",
    "parse_rules_text",
    "rule_from_dict",
    "rule_matches",
    "evaluate",
    "covers",
    "analyze",
    "__version__",
]
