"""Ethernet / IP / transport header parsing.

Parsing is defensive: malformed or truncated headers are flagged on
the returned :class:`Packet` (``malformed`` / ``truncated`` /
``errors``) instead of raising, so a single bad frame never sinks a
whole capture analysis.  Checksums are *not* verified (documented
limitation); the sample-packet builder computes correct ones.
"""
from __future__ import annotations

import ipaddress
import struct
from dataclasses import dataclass, field
from typing import List, Optional

from .pcap import PacketRecord

ETHERTYPE_NAMES = {
    0x0800: "IPv4", 0x86DD: "IPv6", 0x0806: "ARP", 0x8100: "802.1Q",
    0x8847: "MPLS", 0x88CC: "LLDP",
}
IP_PROTOCOL_NAMES = {1: "ICMP", 6: "TCP", 17: "UDP", 58: "ICMPv6", 89: "OSPF"}
_TCP_FLAG_BITS = [(0x01, "FIN"), (0x02, "SYN"), (0x04, "RST"), (0x08, "PSH"),
                  (0x10, "ACK"), (0x20, "URG"), (0x40, "ECE"), (0x80, "CWR")]


def _mac(raw: bytes) -> str:
    return ":".join("%02x" % b for b in raw)


@dataclass
class Packet:
    index: int
    ts: float
    captured_len: int
    original_len: int
    linktype: int
    dst_mac: Optional[str] = None
    src_mac: Optional[str] = None
    ethertype: Optional[int] = None
    ip_version: Optional[int] = None
    src_ip: Optional[str] = None
    dst_ip: Optional[str] = None
    ip_protocol: Optional[int] = None
    ttl: Optional[int] = None
    ip_total_length: Optional[int] = None
    transport: Optional[str] = None
    sport: Optional[int] = None
    dport: Optional[int] = None
    tcp_flags: Optional[int] = None
    icmp_type: Optional[int] = None
    icmp_code: Optional[int] = None
    arp_op: Optional[int] = None
    arp_sender_ip: Optional[str] = None
    arp_target_ip: Optional[str] = None
    payload: bytes = b""
    app: Optional[str] = None
    truncated: bool = False
    malformed: bool = False
    errors: List[str] = field(default_factory=list)

    @property
    def ethertype_name(self) -> str:
        return ETHERTYPE_NAMES.get(self.ethertype, "0x%04x" % self.ethertype
                                    if self.ethertype is not None else "none")

    @property
    def ip_protocol_name(self) -> str:
        return IP_PROTOCOL_NAMES.get(self.ip_protocol, str(self.ip_protocol)
                                     if self.ip_protocol is not None else "none")

    @property
    def tcp_flags_str(self) -> str:
        if self.tcp_flags is None:
            return ""
        return ",".join(name for bit, name in _TCP_FLAG_BITS if self.tcp_flags & bit)

    @property
    def wire_len(self) -> int:
        return self.original_len


class _ParseError(Exception):
    pass


def parse_packet(record: PacketRecord, index: int) -> Packet:
    pkt = Packet(index=index, ts=record.ts, captured_len=len(record.captured),
                 original_len=record.original_len, linktype=record.linktype)
    data = record.captured
    try:
        offset = _link_layer(pkt, data, record.linktype)
        if pkt.ethertype == 0x0806:
            _parse_arp(pkt, data, offset)
        elif pkt.ethertype == 0x0800 or (offset == 0 and data and data[0] >> 4 == 4):
            _parse_ipv4(pkt, data, offset)
        elif pkt.ethertype == 0x86DD or (offset == 0 and data and data[0] >> 4 == 6):
            _parse_ipv6(pkt, data, offset)
        elif pkt.ethertype is not None:
            pkt.payload = data[offset:]
    except _ParseError as exc:
        pkt.malformed = True
        pkt.errors.append(str(exc))
    if pkt.captured_len < pkt.original_len:
        pkt.truncated = True
    return pkt


def _link_layer(pkt: Packet, data: bytes, linktype: int) -> int:
    if linktype == 1:  # Ethernet
        if len(data) < 14:
            raise _ParseError("truncated Ethernet header (%d bytes)" % len(data))
        pkt.dst_mac = _mac(data[0:6])
        pkt.src_mac = _mac(data[6:12])
        pkt.ethertype = struct.unpack_from(">H", data, 12)[0]
        offset = 14
        if pkt.ethertype == 0x8100:  # 802.1Q VLAN tag
            if len(data) < 18:
                raise _ParseError("truncated VLAN tag")
            pkt.ethertype = struct.unpack_from(">H", data, 16)[0]
            offset = 18
        return offset
    if linktype == 113:  # Linux cooked (SLL)
        if len(data) < 16:
            raise _ParseError("truncated Linux cooked header")
        pkt.ethertype = struct.unpack_from(">H", data, 14)[0]
        return 16
    if linktype == 0:  # BSD loopback
        if len(data) < 4:
            raise _ParseError("truncated loopback header")
        return 4
    if linktype == 101:  # raw IP
        return 0
    raise _ParseError("unsupported linktype %d" % linktype)


def _parse_arp(pkt: Packet, data: bytes, off: int) -> None:
    if len(data) < off + 28:
        raise _ParseError("truncated ARP packet")
    htype, ptype, hlen, plen, op = struct.unpack_from(">HHBBH", data, off)
    if ptype == 0x0800 and hlen == 6 and plen == 4:
        pkt.arp_op = op
        pkt.arp_sender_ip = str(ipaddress.IPv4Address(data[off + 14:off + 18]))
        pkt.arp_target_ip = str(ipaddress.IPv4Address(data[off + 24:off + 28]))
    pkt.payload = data[off:]


def _parse_ipv4(pkt: Packet, data: bytes, off: int) -> None:
    if len(data) < off + 20:
        raise _ParseError("truncated IPv4 header")
    first = data[off]
    version, ihl = first >> 4, (first & 0x0F) * 4
    if version != 4:
        raise _ParseError("IPv4 ethertype but version nibble is %d" % version)
    if ihl < 20 or len(data) < off + ihl:
        raise _ParseError("invalid IPv4 header length %d" % ihl)
    total_len = struct.unpack_from(">H", data, off + 2)[0]
    pkt.ip_version = 4
    pkt.ip_total_length = total_len
    pkt.ip_protocol = data[off + 9]
    pkt.ttl = data[off + 8]
    pkt.src_ip = str(ipaddress.IPv4Address(data[off + 12:off + 16]))
    pkt.dst_ip = str(ipaddress.IPv4Address(data[off + 16:off + 20]))
    end = min(len(data), off + total_len) if total_len else len(data)
    _parse_transport(pkt, data[off + ihl:end])


def _parse_ipv6(pkt: Packet, data: bytes, off: int) -> None:
    if len(data) < off + 40:
        raise _ParseError("truncated IPv6 header")
    if data[off] >> 4 != 6:
        raise _ParseError("IPv6 ethertype but version nibble is %d" % (data[off] >> 4))
    pkt.ip_version = 6
    pkt.ip_protocol = data[off + 6]
    pkt.ttl = data[off + 7]
    pkt.ip_total_length = struct.unpack_from(">H", data, off + 4)[0]
    pkt.src_ip = str(ipaddress.IPv6Address(data[off + 8:off + 24]))
    pkt.dst_ip = str(ipaddress.IPv6Address(data[off + 24:off + 40]))
    body = data[off + 40:]
    # walk a few extension headers
    for _ in range(8):
        nxt = pkt.ip_protocol
        if nxt in (0, 43, 60):  # hop-by-hop / routing / dest-opts: len in 8B units
            if len(body) < 2:
                raise _ParseError("truncated IPv6 extension header")
            pkt.ip_protocol = body[0]
            body = body[(body[1] + 1) * 8:]
        elif nxt == 44:  # fragment: stop, upper layer not contiguous here
            pkt.payload = body
            return
        else:
            break
    _parse_transport(pkt, body)


def _parse_transport(pkt: Packet, seg: bytes) -> None:
    proto = pkt.ip_protocol
    if proto == 6:  # TCP
        if len(seg) < 20:
            raise _ParseError("truncated TCP header")
        pkt.transport = "TCP"
        pkt.sport, pkt.dport = struct.unpack_from(">HH", seg, 0)
        pkt.tcp_flags = seg[13]
        hlen = (seg[12] >> 4) * 4
        if hlen < 20:
            raise _ParseError("invalid TCP header length %d" % hlen)
        pkt.payload = seg[hlen:]
    elif proto == 17:  # UDP
        if len(seg) < 8:
            raise _ParseError("truncated UDP header")
        pkt.transport = "UDP"
        pkt.sport, pkt.dport, udp_len = struct.unpack_from(">HHH", seg, 0)
        payload = seg[8:8 + max(0, udp_len - 8)] if udp_len >= 8 else seg[8:]
        pkt.payload = payload
    elif proto in (1, 58):  # ICMP / ICMPv6
        if len(seg) < 2:
            raise _ParseError("truncated ICMP header")
        pkt.transport = "ICMPv6" if proto == 58 else "ICMP"
        pkt.icmp_type, pkt.icmp_code = seg[0], seg[1]
        pkt.payload = seg[2:]
    else:
        pkt.payload = seg
