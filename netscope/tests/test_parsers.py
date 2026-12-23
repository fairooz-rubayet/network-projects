"""Tests for Ethernet/IP/transport parsing on sample packets."""
import struct

import pytest

from netscope import PacketRecord, build_sample_records, parse_packet


@pytest.fixture(scope="module")
def packets():
    return [parse_packet(rec, i) for i, rec in enumerate(build_sample_records())]


class TestSamplePackets:
    def test_arp(self, packets):
        p = packets[0]
        assert p.ethertype_name == "ARP"
        assert p.arp_op == 1
        assert p.arp_sender_ip == "192.168.1.10"
        assert p.arp_target_ip == "192.168.1.1"
        assert p.src_mac == "02:00:00:00:00:0a"

    def test_dns_query_udp(self, packets):
        p = packets[1]
        assert p.ethertype_name == "IPv4"
        assert p.src_ip == "192.168.1.10"
        assert p.dst_ip == "8.8.8.8"
        assert p.transport == "UDP"
        assert p.sport == 53421 and p.dport == 53
        assert p.ip_protocol_name == "UDP"

    def test_tcp_http_request(self, packets):
        p = packets[3]
        assert p.transport == "TCP"
        assert p.sport == 49152 and p.dport == 80
        assert "PSH" in p.tcp_flags_str and "ACK" in p.tcp_flags_str
        assert p.payload.startswith(b"GET /index.html")

    def test_tcp_http_response(self, packets):
        p = packets[4]
        assert p.sport == 80 and p.dport == 49152
        assert p.payload.startswith(b"HTTP/1.1 200 OK")

    def test_icmp_echo(self, packets):
        p = packets[5]
        assert p.transport == "ICMP"
        assert p.icmp_type == 8 and p.icmp_code == 0

    def test_plain_udp(self, packets):
        p = packets[6]
        assert p.transport == "UDP"
        assert p.sport == 123 and p.dport == 123
        assert len(p.payload) == 48

    def test_none_malformed(self, packets):
        assert all(not p.malformed for p in packets)
        assert all(not p.truncated for p in packets)


class TestMalformed:
    def test_truncated_ethernet(self):
        rec = PacketRecord(ts=0.0, captured=b"\x00" * 5, original_len=5, linktype=1)
        p = parse_packet(rec, 0)
        assert p.malformed
        assert p.errors

    def test_truncated_ipv4(self):
        frame = build_sample_records()[1].captured[:25]  # eth + partial IP
        rec = PacketRecord(ts=0.0, captured=frame, original_len=len(frame), linktype=1)
        p = parse_packet(rec, 0)
        assert p.malformed

    def test_capture_truncated_flag(self):
        full = build_sample_records()[1]
        rec = PacketRecord(ts=0.0, captured=full.captured[:40],
                           original_len=full.original_len, linktype=1)
        p = parse_packet(rec, 0)
        assert p.truncated
        assert p.src_ip == "192.168.1.10"  # header still parsed

    def test_unsupported_linktype(self):
        rec = PacketRecord(ts=0.0, captured=b"\x00" * 20, original_len=20, linktype=999)
        p = parse_packet(rec, 0)
        assert p.malformed
        assert "unsupported linktype" in p.errors[0]


class TestVlanAndIpv6:
    def test_vlan_tagged_ipv4(self):
        frame = build_sample_records()[1].captured
        tagged = frame[:12] + struct.pack(">HHH", 0x8100, 0x0064, 0x0800) + frame[14:]
        p = parse_packet(PacketRecord(0.0, tagged, len(tagged), 1), 0)
        assert p.ethertype_name == "IPv4"
        assert p.dst_ip == "8.8.8.8"

    def test_ipv6_udp(self):
        udp = struct.pack(">HHHH", 1111, 2222, 12, 0) + b"data"
        header = struct.pack(">IHBB", 0x60000000, len(udp), 17, 64)
        src = bytes.fromhex("00000000000000000000000000000001")
        dst = bytes.fromhex("fe800000000000000000000000000001")
        frame = b"\x02" * 6 + b"\x03" * 6 + struct.pack(">H", 0x86DD) + header + src + dst + udp
        p = parse_packet(PacketRecord(0.0, frame, len(frame), 1), 0)
        assert p.ip_version == 6
        assert p.src_ip == "::1"
        assert p.dst_ip == "fe80::1"
        assert p.transport == "UDP"
        assert p.sport == 1111 and p.dport == 2222
        assert p.payload == b"data"
