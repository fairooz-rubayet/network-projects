"""Capture analysis: per-packet summaries, statistics, JSON report."""
from __future__ import annotations

from collections import Counter, defaultdict
from typing import Dict, List, Optional

from .dissectors import parse_dns, parse_http
from .filters import compile_filter
from .parsers import Packet, parse_packet
from .pcap import PacketRecord, read_pcap


def _classify(pkt: Packet) -> Dict:
    """Attach application info (DNS/HTTP) to a parsed packet."""
    extra: Dict = {}
    if pkt.transport == "UDP" and (pkt.sport == 53 or pkt.dport == 53):
        dns = parse_dns(pkt.payload)
        if dns is not None:
            pkt.app = "DNS"
            extra["dns"] = dns
    elif pkt.transport == "TCP" and pkt.payload:
        http = parse_http(pkt.payload)
        if http is not None:
            pkt.app = "HTTP"
            extra["http"] = http
    return extra


def _summarize(pkt: Packet, extra: Dict) -> Dict:
    summary = {
        "index": pkt.index,
        "timestamp": pkt.ts,
        "length": pkt.captured_len,
        "wire_length": pkt.original_len,
        "truncated": pkt.truncated,
        "malformed": pkt.malformed,
        "errors": pkt.errors,
        "ethertype": pkt.ethertype_name,
        "application": pkt.app,
    }
    if pkt.src_mac is not None:
        summary["ethernet"] = {"src": pkt.src_mac, "dst": pkt.dst_mac}
    if pkt.ip_version is not None:
        summary["ip"] = {
            "version": pkt.ip_version,
            "src": pkt.src_ip,
            "dst": pkt.dst_ip,
            "protocol": pkt.ip_protocol_name,
            "ttl": pkt.ttl,
            "total_length": pkt.ip_total_length,
        }
    if pkt.transport in ("TCP", "UDP"):
        entry = {"name": pkt.transport, "src_port": pkt.sport, "dst_port": pkt.dport}
        if pkt.transport == "TCP":
            entry["flags"] = pkt.tcp_flags_str
        summary["transport"] = entry
    elif pkt.transport:
        summary["transport"] = {"name": pkt.transport, "type": pkt.icmp_type, "code": pkt.icmp_code}
    if pkt.ethertype == 0x0806 and pkt.arp_op is not None:
        summary["arp"] = {"op": pkt.arp_op, "sender_ip": pkt.arp_sender_ip,
                          "target_ip": pkt.arp_target_ip}
    summary.update(extra)
    return summary


def analyze_records(records: List[PacketRecord], filter_expr: Optional[str] = None) -> Dict:
    predicate = compile_filter(filter_expr)
    summaries: List[Dict] = []
    eth_counts: Counter = Counter()
    ip_counts: Counter = Counter()
    transport_counts: Counter = Counter()
    app_counts: Counter = Counter()
    talker_bytes: Dict[str, int] = defaultdict(int)
    talker_pkts: Dict[str, int] = Counter()
    malformed = 0
    total_bytes = 0

    for idx, rec in enumerate(records):
        pkt = parse_packet(rec, idx)
        extra = _classify(pkt)
        if not predicate(pkt):
            continue
        summaries.append(_summarize(pkt, extra))
        eth_counts[pkt.ethertype_name] += 1
        if pkt.ip_protocol_name != "none":
            ip_counts[pkt.ip_protocol_name] += 1
        if pkt.transport:
            transport_counts[pkt.transport] += 1
        if pkt.app:
            app_counts[pkt.app] += 1
        if pkt.malformed:
            malformed += 1
        size = pkt.ip_total_length or pkt.captured_len
        total_bytes += size
        for ip in (pkt.src_ip, pkt.dst_ip):
            if ip:
                talker_bytes[ip] += size
                talker_pkts[ip] += 1

    top_talkers = [
        {"ip": ip, "packets": talker_pkts[ip], "bytes": nbytes}
        for ip, nbytes in sorted(talker_bytes.items(), key=lambda kv: -kv[1])[:10]
    ]
    stamps = [s["timestamp"] for s in summaries]
    return {
        "filter": filter_expr or "",
        "total_captured": len(records),
        "summary": {
            "packets": len(summaries),
            "bytes": total_bytes,
            "duration_s": (max(stamps) - min(stamps)) if len(stamps) >= 2 else 0.0,
            "first_ts": min(stamps) if stamps else None,
            "last_ts": max(stamps) if stamps else None,
            "malformed": malformed,
        },
        "protocol_distribution": {
            "ethertype": dict(sorted(eth_counts.items())),
            "ip_protocol": dict(sorted(ip_counts.items())),
            "transport": dict(sorted(transport_counts.items())),
            "application": dict(sorted(app_counts.items())),
        },
        "top_talkers": top_talkers,
        "packets": summaries,
    }


def analyze_pcap(path, filter_expr: Optional[str] = None) -> Dict:
    records = read_pcap(path)
    report = analyze_records(records, filter_expr)
    report["source"] = str(path)
    report["linktype"] = records[0].linktype if records else None
    return report


def format_summary(report: Dict) -> str:
    s = report["summary"]
    dist = report["protocol_distribution"]
    lines = [
        "source: %s" % report.get("source", "<records>"),
        "packets: %d (captured %d)%s" % (
            s["packets"], report["total_captured"],
            " filter=%r" % report["filter"] if report.get("filter") else ""),
        "bytes: %d  duration: %.3fs  malformed: %d" % (s["bytes"], s["duration_s"], s["malformed"]),
        "ethertypes: %s" % _fmt_counts(dist["ethertype"]),
        "ip protocols: %s" % _fmt_counts(dist["ip_protocol"]),
        "transport: %s" % _fmt_counts(dist["transport"]),
        "application: %s" % (_fmt_counts(dist["application"]) or "none"),
    ]
    if report["top_talkers"]:
        lines.append("top talkers:")
        for t in report["top_talkers"][:5]:
            lines.append("  %-16s %5d packets %8d bytes" % (t["ip"], t["packets"], t["bytes"]))
    return "\n".join(lines)


def _fmt_counts(counts: Dict[str, int]) -> str:
    return ", ".join("%s=%d" % (k, v) for k, v in sorted(counts.items(), key=lambda kv: -kv[1])) or "none"
