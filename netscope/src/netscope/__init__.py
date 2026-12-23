"""netscope: offline network protocol analysis for PCAP files.

Quick start::

    from netscope import analyze_pcap

    report = analyze_pcap("capture.pcap", filter_expr="tcp and port 80")
    print(report["summary"], report["protocol_distribution"])
"""
from .analyze import analyze_pcap, analyze_records, format_summary
from .dissectors import parse_dns, parse_http
from .filters import compile_filter
from .parsers import Packet, parse_packet
from .pcap import PacketRecord, read_pcap, write_pcap
from .sample import build_sample_records, write_sample_pcap

__version__ = "0.1.0"

__all__ = [
    "analyze_pcap",
    "analyze_records",
    "format_summary",
    "read_pcap",
    "write_pcap",
    "PacketRecord",
    "Packet",
    "parse_packet",
    "parse_dns",
    "parse_http",
    "compile_filter",
    "build_sample_records",
    "write_sample_pcap",
    "__version__",
]
