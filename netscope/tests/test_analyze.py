"""Tests for capture statistics and JSON reports."""
import json

import pytest

from netscope import analyze_pcap, write_pcap, write_sample_pcap


@pytest.fixture(scope="module")
def report(tmp_path_factory):
    path = tmp_path_factory.mktemp("cap") / "sample.pcap"
    write_sample_pcap(path)
    return analyze_pcap(path)


class TestSummary:
    def test_counts(self, report):
        s = report["summary"]
        assert s["packets"] == 7
        assert s["malformed"] == 0
        assert s["bytes"] > 0
        assert s["duration_s"] == pytest.approx(0.6, abs=1e-6)

    def test_distributions(self, report):
        d = report["protocol_distribution"]
        assert d["ethertype"] == {"ARP": 1, "IPv4": 6}
        assert d["transport"] == {"ICMP": 1, "TCP": 2, "UDP": 3}
        assert d["application"] == {"DNS": 2, "HTTP": 2}
        assert d["ip_protocol"] == {"ICMP": 1, "TCP": 2, "UDP": 3}

    def test_top_talkers(self, report):
        talkers = report["top_talkers"]
        assert talkers[0]["ip"] == "192.168.1.10"
        assert talkers[0]["packets"] == 6
        ips = [t["ip"] for t in talkers]
        assert "8.8.8.8" in ips and "93.184.216.34" in ips

    def test_packet_details(self, report):
        pkts = report["packets"]
        assert pkts[0]["arp"]["target_ip"] == "192.168.1.1"
        assert pkts[1]["dns"]["questions"][0]["name"] == "example.com"
        assert pkts[2]["dns"]["answers"][0]["data"] == "93.184.216.34"
        assert pkts[3]["http"]["method"] == "GET"
        assert pkts[4]["http"]["status"] == 200
        assert pkts[3]["transport"]["flags"] == "PSH,ACK"

    def test_json_serializable(self, report):
        text = json.dumps(report)
        loaded = json.loads(text)
        assert loaded["summary"]["packets"] == 7


class TestEmptyCapture:
    def test_empty_report(self, tmp_path):
        path = tmp_path / "empty.pcap"
        write_pcap(path, [])
        report = analyze_pcap(path)
        assert report["summary"]["packets"] == 0
        assert report["summary"]["duration_s"] == 0.0
        assert report["top_talkers"] == []
        assert report["packets"] == []
