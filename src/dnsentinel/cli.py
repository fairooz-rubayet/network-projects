"""Command-line interface: ``python -m dnsentinel`` or ``dnsentinel``."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import List, Optional, Set

from .core import audit_zone, DMARCRecord, SPFRecord, TTLInfo, WildcardWarning, detect_typosquat


def _parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="dnsentinel",
        description="DNS zone-file security auditor (SPF, DMARC, DNSSEC posture, wildcard and TTL checks, typosquat detection)",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_audit = sub.add_parser("audit", help="Audit a DNS zone or domain")
    p_audit.add_argument("domain", help="Domain to audit")
    p_audit.add_argument(
        "--txt",
        nargs="+",
        default=[],
        help="One or more TXT record contents (e.g. 'v=spf1 -all'). Repeat for multiple records.",
    )
    p_audit.add_argument(
        "--labels",
        nargs="+",
        default=[],
        help="Zone labels to check for wildcards (e.g. '*.example.com'). Repeat for multiple.",
    )
    p_audit.add_argument(
        "--ttl",
        nargs="+",
        type=int,
        default=[],
        help="TTL values in seconds. Repeat for multiple.",
    )
    p_audit.add_argument(
        "--known-domains",
        nargs="+",
        default=[],
        help="Known safe domain labels for typosquat comparison.",
    )

    p_demo = sub.add_parser("demo", help="Run a demo audit on sample data")

    return parser


def _cmd_audit(args: argparse.Namespace) -> int:
    domain = args.domain.lower()
    txt_records = args.txt
    labels = [l.lower() for l in args.labels]
    ttl_values = args.ttl
    known_domains = set(d.lower() for d in args.known_domains)

    result = audit_zone(domain, txt_records, labels=labels, ttl_values=ttl_values, known_safe_domains=known_domains)

    # Human-readable output
    print(f"DNS audit for: {result.domain}")
    print("-" * 40)

    if result.spf:
        print(f"SPF:    {result.spf.raw}")
        if result.spf.is_neutral_or_none():
            print("  ! Neutral/permissive policy — consider tightening")
        if result.spf.mechanisms:
            print(f"  Mechanisms: {', '.join(result.spf.mechanisms)}")

    if result.dmarc:
        print(f"DMARC:  {result.dmarc.raw}")
        pol = result.dmarc.enforcement_policy()
        print(f"  Policy: {pol}")
        if pol == "none":
            print("  ! Policy is 'none' — upgrade to 'quarantine' or 'reject'")

    if result.wildcards:
        for wc in result.wildcards:
            tag = " (placeholder)" if wc.placeholder else ""
            print(f"Wildcard: {wc.label}{tag}")

    if result.ttl:
        flag = "  ^ LOW TTL" if result.ttl.flagged else ""
        print(f"TTL:    typical={result.ttl.typical}s{minimum=}s{flag}")
        if result.ttl.flagged:
            print("  ! Low TTL detected")

    if result.typosquat:
        print("  ! Possible typosquatting risk detected")

    if result.notes:
        print("Notes:")
        for n in result.notes:
            print(f"  - {n}")

    if not any([result.spf, result.dmarc, result.wildcards, result.ttl.flagged if result.ttl else False, result.typosquat, result.notes]):
        print("No significant findings.")

    return 0


def _cmd_demo() -> int:
    print("dnsentinel demo")
    print("=" * 50)

    # Sample SPF + DMARC + wildcards + low TTL
    r = audit_zone(
        "example.com",
        txt_records=[
            "v=spf1 ip4:10.0.0.0/24 ip4:192.168.0.0/16 -all",
            "v=DMARC1 p=quarantine pct=100 rua=mailto:dmarc@example.com",
        ],
        labels=["*.example.com", "test.example.com"],
        ttl_values=[300, 3600, 86400],
        known_safe_domains={"example.com", "google.com"},
    )
    print(f"Domain: {r.domain}")
    if r.spf:
        print(f"SPF: {r.spf.raw}")
        if r.spf.is_neutral_or_none():
            print("  ! Neutral/permissive SPF policy")
    if r.dmarc:
        print(f"DMARC: {r.dmarc.raw}")
    if r.wildcards:
        for wc in r.wildcards:
            print(f"  Wildcard: {wc.label}")
    if r.ttl:
        print(f"  TTL: typical={r.ttl.typical}s")
    if r.typosquat:
        print("  ! Typosquat risk")
    for n in r.notes:
        print(f"  Note: {n}")

    # Now a typosquat demo
    r2 = audit_zone(
        "paypa1.com",  # typo
        txt_records=["v=spf1 -all"],
        known_safe_domains={"example.com"},
    )
    print("\n--- Typosquat demo ---")
    print(f"Domain: {r2.domain}, typosquat={r2.typosquat}")
    for n in r2.notes:
        print(f"  Note: {n}")

    return 0


def main(argv: Optional[List[str]] = None) -> int:
    parser = _parse_args()
    args = parser.parse_args(argv)
    if args.command == "audit":
        return _cmd_audit(args)
    if args.command == "demo":
        return _cmd_demo()
    parser.print_help()
    return 2


if __name__ == "__main__":
    sys.exit(main())