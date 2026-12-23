"""Tests for the display-filter language."""
import pytest

from netscope import analyze_pcap, build_sample_records, compile_filter, parse_packet, write_sample_pcap


@pytest.fixture(scope="module")
def packets():
    return [parse_packet(rec, i) for i, rec in enumerate(build_sample_records())]


def count(expr, packets):
    pred = compile_filter(expr)
    return sum(1 for p in packets if pred(p))


class TestPrimitives:
    def test_tcp_udp_icmp(self, packets):
        assert count("tcp", packets) == 2
        assert count("udp", packets) == 3
        assert count("icmp", packets) == 1

    def test_ip_arp(self, packets):
        assert count("ip", packets) == 6
        assert count("arp", packets) == 1

    def test_port(self, packets):
        assert count("port 53", packets) == 2
        assert count("dst port 80", packets) == 1
        assert count("src port 80", packets) == 1
        assert count("port 123", packets) == 1

    def test_host(self, packets):
        assert count("host 8.8.8.8", packets) == 2
        assert count("src host 192.168.1.10", packets) == 4  # ARP carries no IP src
        assert count("dst host 192.168.1.1", packets) == 2

    def test_net(self, packets):
        assert count("net 192.168.1.0/24", packets) == 6  # every IPv4 packet touches the subnet
        assert count("dst net 10.0.0.0/8", packets) == 0

    def test_app_primitives_need_classification(self, packets):
        packets[1].app = "DNS"
        packets[3].app = "HTTP"
        assert count("dns", packets) == 1
        assert count("http", packets) == 1


class TestCombinators:
    def test_and_or_not(self, packets):
        assert count("udp and dst port 53", packets) == 1
        assert count("tcp or icmp", packets) == 3
        assert count("not tcp", packets) == 5

    def test_parentheses(self, packets):
        assert count("(tcp or udp) and port 53", packets) == 2
        assert count("ip and not host 192.168.1.1", packets) >= 3

    def test_case_insensitive(self, packets):
        assert count("TCP AND PORT 80", packets) == 2
        assert count("Udp Or Arp", packets) == 4

    def test_empty_matches_all(self, packets):
        assert count("", packets) == 7
        assert count(None, packets) == 7


class TestSyntaxErrors:
    @pytest.mark.parametrize("expr", [
        "tcp and", "(tcp", "bogus", "port abc", "port 99999", "host notanip",
        "net 999.0.0.0/8", "src", "tcp udp",
    ])
    def test_invalid(self, expr):
        with pytest.raises(ValueError):
            compile_filter(expr)


class TestFilterOnAnalysis:
    def test_filter_reduces_report(self, tmp_path):
        path = tmp_path / "s.pcap"
        write_sample_pcap(path)
        report = analyze_pcap(path, "dns")
        assert report["total_captured"] == 7
        assert report["summary"]["packets"] == 2
        assert report["protocol_distribution"]["application"] == {"DNS": 2}

    def test_bad_filter_raises(self, tmp_path):
        path = tmp_path / "s.pcap"
        write_sample_pcap(path)
        with pytest.raises(ValueError):
            analyze_pcap(path, "tcp and")
