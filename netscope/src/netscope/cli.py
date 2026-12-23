"""Command-line interface: ``netscope``.

Usage:
    netscope analyze capture.pcap [--filter "tcp port 80"] [-o report.json] [--json]
    netscope sample [-o sample.pcap]
    netscope demo
    netscope live [--interface ETH] [--count N] [--filter EXPR]

Only analyse traffic you are authorised to capture.  Offline PCAP
analysis needs no privileges and is the default path.
"""
from __future__ import annotations

import argparse
import json
import sys
import tempfile
from pathlib import Path
from typing import Optional, Sequence

from .analyze import analyze_pcap, analyze_records, format_summary
from .pcap import PacketRecord
from .sample import write_sample_pcap


def _cmd_analyze(args) -> int:
    try:
        report = analyze_pcap(args.pcap, args.filter)
    except (OSError, ValueError) as exc:
        print("error: %s" % exc, file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(report, indent=2))
        return 0
    print(format_summary(report))
    if args.output:
        Path(args.output).write_text(json.dumps(report, indent=2), encoding="utf-8")
        print("JSON report written to %s" % args.output)
    return 0


def _cmd_sample(args) -> int:
    write_sample_pcap(args.output)
    print("wrote %s (7 packets: ARP, DNS query/response, HTTP request/response, ICMP echo, UDP)" % args.output)
    return 0


def _cmd_demo() -> int:
    print("netscope demo")
    print("-" * 70)
    with tempfile.TemporaryDirectory() as tmp:
        path = str(Path(tmp) / "sample.pcap")
        write_sample_pcap(path)
        report = analyze_pcap(path)
        print(format_summary(report))
        apps = report["protocol_distribution"]["application"]
        assert report["summary"]["packets"] == 7
        assert apps.get("DNS") == 2 and apps.get("HTTP") == 2
        dns = [p for p in report["packets"] if p.get("dns")]
        http = [p for p in report["packets"] if p.get("http")]
        print("-" * 70)
        print("DNS: %s -> %s" % (
            dns[0]["dns"]["questions"][0]["name"],
            dns[1]["dns"]["answers"][0]["data"]))
        print("HTTP: %s %s  |  response %s" % (
            http[0]["http"]["method"], http[0]["http"]["target"], http[1]["http"]["status"]))
        filtered = analyze_pcap(path, "udp and dst port 53")
        print("filter 'udp and dst port 53': %d packet(s)" % filtered["summary"]["packets"])
        assert filtered["summary"]["packets"] == 1
    print("demo OK: all checks passed")
    return 0


def _cmd_live(args) -> int:
    try:
        from scapy.all import sniff
    except ImportError:
        print("error: live capture requires scapy (pip install 'netscope[live]')",
              file=sys.stderr)
        print("on Windows also install Npcap; on Linux run with sudo or grant CAP_NET_RAW.",
              file=sys.stderr)
        print("offline analysis needs no privileges: netscope analyze capture.pcap",
              file=sys.stderr)
        return 3
    print("capturing %d packets (only capture traffic you are authorised to analyse)..."
          % args.count, file=sys.stderr)
    raw_packets = sniff(iface=args.interface or None, count=args.count)
    records = [PacketRecord(ts=float(p.time), captured=bytes(p),
                            original_len=len(p), linktype=1)
               for p in raw_packets]
    report = analyze_records(records, args.filter)
    report["source"] = "live capture"
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(format_summary(report))
    if args.output:
        Path(args.output).write_text(json.dumps(report, indent=2), encoding="utf-8")
        print("JSON report written to %s" % args.output)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="netscope", description="Offline PCAP network protocol analyzer")
    sub = parser.add_subparsers(dest="command", required=True)

    p_an = sub.add_parser("analyze", help="analyse a PCAP file (offline, no privileges)")
    p_an.add_argument("pcap")
    p_an.add_argument("--filter", default=None,
                      help="e.g. 'tcp and port 80', 'udp dst port 53', 'not arp'")
    p_an.add_argument("-o", "--output", default=None, help="write JSON report here")
    p_an.add_argument("--json", action="store_true", help="print full JSON report to stdout")

    p_s = sub.add_parser("sample", help="write the bundled synthetic sample PCAP")
    p_s.add_argument("-o", "--output", default="sample.pcap")

    sub.add_parser("demo", help="analyse the synthetic sample and self-check")

    p_live = sub.add_parser("live", help="live capture via scapy (optional extra)")
    p_live.add_argument("--interface", default=None)
    p_live.add_argument("--count", type=int, default=20)
    p_live.add_argument("--filter", default=None)
    p_live.add_argument("-o", "--output", default=None)
    p_live.add_argument("--json", action="store_true")
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "analyze":
        return _cmd_analyze(args)
    if args.command == "sample":
        return _cmd_sample(args)
    if args.command == "demo":
        return _cmd_demo()
    return _cmd_live(args)


if __name__ == "__main__":
    sys.exit(main())
