"""Tests for the netscope CLI."""
import importlib.util
import json

import pytest

from netscope.cli import main


class TestCli:
    def test_demo(self, capsys):
        assert main(["demo"]) == 0
        out = capsys.readouterr().out
        assert "application: DNS=2, HTTP=2" in out
        assert "demo OK" in out

    def test_sample_and_analyze_json_stdout(self, tmp_path, capsys):
        pcap = tmp_path / "s.pcap"
        assert main(["sample", "-o", str(pcap)]) == 0
        capsys.readouterr()
        assert main(["analyze", str(pcap), "--json"]) == 0
        report = json.loads(capsys.readouterr().out)
        assert report["summary"]["packets"] == 7

    def test_analyze_to_file(self, tmp_path, capsys):
        pcap = tmp_path / "s.pcap"
        out_json = tmp_path / "report.json"
        assert main(["sample", "-o", str(pcap)]) == 0
        assert main(["analyze", str(pcap), "--filter", "http", "-o", str(out_json)]) == 0
        report = json.loads(out_json.read_text(encoding="utf-8"))
        assert report["summary"]["packets"] == 2
        assert "top talkers" in capsys.readouterr().out

    def test_analyze_missing_file(self, tmp_path, capsys):
        assert main(["analyze", str(tmp_path / "nope.pcap")]) == 2

    def test_analyze_bad_filter(self, tmp_path, capsys):
        pcap = tmp_path / "s.pcap"
        assert main(["sample", "-o", str(pcap)]) == 0
        assert main(["analyze", str(pcap), "--filter", "tcp and"]) == 2

    def test_live_without_scapy(self, capsys):
        if importlib.util.find_spec("scapy") is not None:
            pytest.skip("scapy is installed; live path would be exercised")
        assert main(["live", "--count", "1"]) == 3
        assert "scapy" in capsys.readouterr().err
