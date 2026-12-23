"""Command-line interface: ``fwguard``.

Usage:
    fwguard analyze RULES.txt [--json out.json] [--fail-on high]
    fwguard eval RULES.txt --src 10.0.0.1 --dst 8.8.8.8 --proto tcp --dport 443
    fwguard demo
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Optional, Sequence

from .core import Packet, RuleParseError, analyze, evaluate, parse_rules_text

DEMO_RULES = """# office access + one shadowed mistake + one risky shortcut
allow tcp from 10.0.0.0/24 to any port 22
allow tcp from any to 203.0.113.10 port 443
deny any from any to any
allow tcp from 10.0.0.0/24 to any port 22
allow tcp from any to any port 3389
"""


def _load_rules(path: str):
    text = Path(path).read_text(encoding="utf-8", errors="replace")
    if text.lstrip().startswith("["):
        import json as _json
        from .core import rule_from_dict
        return [rule_from_dict(d, i + 1) for i, d in enumerate(_json.loads(text))]
    return parse_rules_text(text)


def _cmd_analyze(args) -> int:
    try:
        rules = _load_rules(args.rules)
    except (RuleParseError, ValueError) as exc:
        print("error: %s" % exc, file=sys.stderr)
        return 2
    findings = analyze(rules)
    if args.json:
        Path(args.json).write_text(json.dumps(
            {"rules": len(rules), "findings": findings}, indent=2), encoding="utf-8")
        print("json report: %s" % args.json)
    print("%s: %d rule(s), %d finding(s)" % (args.rules, len(rules), len(findings)))
    for f in findings:
        print("  [%s] %s rule=%s %s" % (f["severity"], f["type"], f.get("rule"), f["message"]))
    rank = {"low": 1, "medium": 2, "high": 3}
    if args.fail_on and any(rank.get(f["severity"], 0) >= rank[args.fail_on] for f in findings):
        return 1
    return 0


def _cmd_eval(args) -> int:
    try:
        rules = _load_rules(args.rules)
    except (RuleParseError, ValueError) as exc:
        print("error: %s" % exc, file=sys.stderr)
        return 2
    packet = Packet(src_ip=args.src, dst_ip=args.dst, protocol=args.proto,
                    sport=args.sport, dport=args.dport,
                    direction=args.direction, iface=args.iface)
    verdict, idx = evaluate(rules, packet, default=args.default)
    print("verdict=%s rule=%s packet=%s" % (
        verdict, (idx + 1) if idx is not None else None, packet))
    return 0


def _cmd_demo() -> int:
    print("fwguard demo")
    print("-" * 64)
    rules = parse_rules_text(DEMO_RULES)
    for i, rule in enumerate(rules, 1):
        print("  %d: %s" % (i, rule))
    print("-" * 64)
    cases = [
        Packet("10.0.0.5", "203.0.113.10", "tcp", 50000, 22),
        Packet("198.51.100.9", "203.0.113.10", "tcp", 50000, 443),
        Packet("198.51.100.9", "203.0.113.10", "udp", 50000, 53),
    ]
    for pkt in cases:
        verdict, idx = evaluate(rules, pkt)
        print("%s:%s -> %s verdict=%s (rule %s)" % (
            pkt.src_ip, pkt.dport, pkt.dst_ip, verdict, (idx + 1) if idx is not None else None))
    findings = analyze(rules)
    for f in findings:
        print("finding [%s] %s: %s" % (f["severity"], f["type"], f["message"]))
    types = {f["type"] for f in findings}
    assert "redundant" in types and "permissive_sensitive_port" in types
    print("demo OK")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="fwguard", description="Firewall rule analyzer and evaluator")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("demo", help="sample ruleset: evaluation + shadow/permissive findings")

    p_an = sub.add_parser("analyze", help="analyze a rules file (DSL text or JSON list)")
    p_an.add_argument("rules")
    p_an.add_argument("--json", default=None)
    p_an.add_argument("--fail-on", choices=["low", "medium", "high"], default=None)

    p_ev = sub.add_parser("eval", help="evaluate one packet (first match wins)")
    p_ev.add_argument("rules")
    p_ev.add_argument("--src", required=True)
    p_ev.add_argument("--dst", required=True)
    p_ev.add_argument("--proto", default="tcp")
    p_ev.add_argument("--sport", type=int, default=None)
    p_ev.add_argument("--dport", type=int, default=None)
    p_ev.add_argument("--direction", default="in", choices=["in", "out"])
    p_ev.add_argument("--iface", default=None)
    p_ev.add_argument("--default", default="deny", choices=["allow", "deny", "reject"])
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "demo":
        return _cmd_demo()
    if args.command == "analyze":
        return _cmd_analyze(args)
    return _cmd_eval(args)


if __name__ == "__main__":
    sys.exit(main())
