"""Deterministic synthetic packet generation for demos and tests.

Builds 7 packets with correct IPv4/TCP/UDP/ICMP checksums: an ARP
request, a DNS query/response pair, an HTTP request/response pair,
an ICMP echo, and a plain UDP datagram.  ``netscope sample`` writes
them as a PCAP; the test suite uses the same builder as ground truth.
"""
from __future__ import annotations

import ipaddress
import struct
from typing import List

from .pcap import PacketRecord, write_pcap

BASE_TS = 1_700_000_000.0


def _checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    total = 0
    for i in range(0, len(data), 2):
        total += (data[i] << 8) | data[i + 1]
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def _pseudo(src: str, dst: str, proto: int, length: int) -> bytes:
    return (ipaddress.IPv4Address(src).packed + ipaddress.IPv4Address(dst).packed
            + struct.pack(">BBH", 0, proto, length))


def eth(dst: bytes, src: bytes, ethertype: int, payload: bytes) -> bytes:
    return dst + src + struct.pack(">H", ethertype) + payload


def ipv4(src: str, dst: str, proto: int, payload: bytes, ident: int = 1, ttl: int = 64) -> bytes:
    total = 20 + len(payload)
    header = struct.pack(">BBHHHBBH4s4s", 0x45, 0, total, ident, 0x4000, ttl, proto, 0,
                         ipaddress.IPv4Address(src).packed,
                         ipaddress.IPv4Address(dst).packed)
    csum = _checksum(header)
    header = header[:10] + struct.pack(">H", csum) + header[12:]
    return header + payload


def tcp(src: str, dst: str, sport: int, dport: int, seq: int, ack: int,
        flags: int, payload: bytes = b"") -> bytes:
    header = struct.pack(">HHIIHHHH", sport, dport, seq, ack, (5 << 12) | flags, 65535, 0, 0)
    csum = _checksum(_pseudo(src, dst, 6, len(header) + len(payload)) + header + payload)
    header = header[:16] + struct.pack(">H", csum) + header[18:]
    return header + payload


def udp(src: str, dst: str, sport: int, dport: int, payload: bytes = b"") -> bytes:
    length = 8 + len(payload)
    header = struct.pack(">HHHH", sport, dport, length, 0)
    csum = _checksum(_pseudo(src, dst, 17, length) + header + payload)
    header = header[:6] + struct.pack(">H", csum or 0xFFFF)
    return header + payload


def icmp_echo(identifier: int = 0x1234, seq: int = 1, payload: bytes = b"abcdefgh") -> bytes:
    body = struct.pack(">BBHHH", 8, 0, 0, identifier, seq) + payload
    csum = _checksum(body)
    return body[:2] + struct.pack(">H", csum) + body[4:]


def arp_request(sender_ip: str, target_ip: str, sender_mac: bytes) -> bytes:
    payload = struct.pack(">HHBBH", 1, 0x0800, 6, 4, 1)
    payload += sender_mac + ipaddress.IPv4Address(sender_ip).packed
    payload += b"\x00" * 6 + ipaddress.IPv4Address(target_ip).packed
    return eth(b"\xff" * 6, sender_mac, 0x0806, payload)


def dns_name(name: str) -> bytes:
    out = bytearray()
    for label in name.split("."):
        out.append(len(label))
        out += label.encode()
    out.append(0)
    return bytes(out)


def dns_query(name: str = "example.com", qtype: int = 1, msg_id: int = 0x1234) -> bytes:
    header = struct.pack(">HHHHHH", msg_id, 0x0100, 1, 0, 0, 0)
    return header + dns_name(name) + struct.pack(">HH", qtype, 1)


def dns_response(name: str = "example.com", answer_ip: str = "93.184.216.34",
                 msg_id: int = 0x1234, ttl: int = 300) -> bytes:
    header = struct.pack(">HHHHHH", msg_id, 0x8180, 1, 1, 0, 0)
    question = dns_name(name) + struct.pack(">HH", 1, 1)
    answer = b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, ttl, 4) + ipaddress.IPv4Address(answer_ip).packed
    return header + question + answer


def build_sample_records() -> List[PacketRecord]:
    mac_a = bytes.fromhex("02000000000a")
    mac_b = bytes.fromhex("020000000001")
    mac_dst = bytes.fromhex("020000000064")
    frames: List[bytes] = []
    frames.append(arp_request("192.168.1.10", "192.168.1.1", mac_a))
    frames.append(eth(mac_dst, mac_a, 0x0800,
                      ipv4("192.168.1.10", "8.8.8.8", 17,
                           udp("192.168.1.10", "8.8.8.8", 53421, 53, dns_query()))))
    frames.append(eth(mac_a, mac_dst, 0x0800,
                      ipv4("8.8.8.8", "192.168.1.10", 17,
                           udp("8.8.8.8", "192.168.1.10", 53, 53421, dns_response()))))
    http_req = (b"GET /index.html HTTP/1.1\r\nHost: example.com\r\n"
                b"User-Agent: NetScope-Sample\r\n\r\n")
    frames.append(eth(mac_dst, mac_a, 0x0800,
                      ipv4("192.168.1.10", "93.184.216.34", 6,
                           tcp("192.168.1.10", "93.184.216.34", 49152, 80, 1000, 0, 0x18, http_req))))
    http_resp = (b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n"
                 b"Content-Length: 13\r\nServer: NetScope-Sample\r\n\r\n<html>hi</html>")
    frames.append(eth(mac_a, mac_dst, 0x0800,
                      ipv4("93.184.216.34", "192.168.1.10", 6,
                           tcp("93.184.216.34", "192.168.1.10", 80, 49152, 5000, 1000 + len(http_req), 0x18, http_resp))))
    frames.append(eth(mac_b, mac_a, 0x0800,
                      ipv4("192.168.1.10", "192.168.1.1", 1, icmp_echo())))
    frames.append(eth(mac_dst, mac_a, 0x0800,
                      ipv4("192.168.1.10", "192.168.1.1", 17,
                           udp("192.168.1.10", "192.168.1.1", 123, 123, b"\x1b" + b"\x00" * 47))))
    return [PacketRecord(ts=BASE_TS + i * 0.1, captured=f, original_len=len(f), linktype=1)
            for i, f in enumerate(frames)]


def write_sample_pcap(path) -> None:
    write_pcap(path, build_sample_records())
