"""Tests for rule parsing, evaluation, and shadow/permissive analysis."""
import json

import pytest

from fwguard import Packet, RuleParseError, analyze, evaluate, parse_rule_line, parse_rules_text, rule_from_dict
from fwguard.cli import main

SAMPLE = """allow tcp from 10.0.0.0/24 to any port 22
allow tcp from any to 203.0.113.10 port 443
deny any from any to any
"""


class TestParsing:
    def test_basic_rule(self):
        r = parse_rule_line("allow tcp from 10.0.0.0/24 to any port 443")
        assert r.action == "allow" and r.protocol == "tcp"
        assert r.src_text == "10.0.0.0/24"
        assert r.port_ranges == [(443, 443)]

    def test_synonyms_and_defaults(self):
        r = parse_rule_line("accept udp from any to 8.8.8.8")
        assert r.action == "allow" and r.port_ranges is None
        r2 = parse_rule_line("drop all from any to any")
        assert r2.action == "deny" and r2.protocol == "any"

    def test_port_list_and_range(self):
        r = parse_rule_line("allow tcp from any to any port 22,80,8000-9000")
        assert r.port_ranges == [(22, 22), (80, 80), (8000, 9000)]

    def test_direction_and_iface(self):
        r = parse_rule_line("allow tcp from any to any port 53 out eth0")
        assert r.direction == "out" and r.iface == "eth0"

    def test_comments_and_blanks(self):
        rules = parse_rules_text("# header\n\nallow tcp from any to any # trailing\n")
        assert len(rules) == 1

    @pytest.mark.parametrize("line", [
        "permit tcp from any to any",
        "allow tcp to any from any",
        "allow tcp from any to any port http",
        "allow tcp from any to any port 99999",
        "allow tcp from not-an-ip to any",
    ])
    def test_invalid_lines(self, line):
        with pytest.raises(RuleParseError):
            parse_rule_line(line)

    def test_rule_from_dict(self):
        r = rule_from_dict({"action": "allow", "protocol": "tcp", "src": "10.0.0.0/24",
                            "dst": "any", "ports": "443"})
        assert r.action == "allow" and r.port_ranges == [(443, 443)]


class TestEvaluate:
    @pytest.fixture()
    def rules(self):
        return parse_rules_text(SAMPLE)

    def test_first_match_allow(self, rules):
        verdict, idx = evaluate(rules, Packet("10.0.0.9", "203.0.113.5", "tcp", dport=22))
        assert (verdict, idx) == ("allow", 0)

    def test_second_rule(self, rules):
        verdict, idx = evaluate(rules, Packet("198.51.100.9", "203.0.113.10", "tcp", dport=443))
        assert (verdict, idx) == ("allow", 1)

    def test_deny_all_catches_rest(self, rules):
        verdict, idx = evaluate(rules, Packet("198.51.100.9", "203.0.113.10", "udp", dport=53))
        assert (verdict, idx) == ("deny", 2)

    def test_default_policy(self, rules):
        verdict, idx = evaluate(rules[:2], Packet("198.51.100.9", "203.0.113.10", "udp", dport=53))
        assert (verdict, idx) == ("deny", None)

    def test_direction_iface(self):
        rules = parse_rules_text("allow tcp from any to any port 80 out eth0\n")
        assert evaluate(rules, Packet("1.1.1.1", "2.2.2.2", "tcp", dport=80,
                                      direction="out", iface="eth0")) == ("allow", 0)
        assert evaluate(rules, Packet("1.1.1.1", "2.2.2.2", "tcp", dport=80,
                                      direction="in", iface="eth0")) == ("deny", None)


class TestAnalyze:
    def test_shadowed_and_redundant(self):
        rules = parse_rules_text(
            "allow tcp from 10.0.0.0/24 to any port 22\n"    # rule 1: allow
            "deny tcp from 10.0.0.0/24 to any port 22\n"    # rule 2: shadowed (deny same scope as earlier allow)
            "allow tcp from 10.0.0.0/24 to any port 22\n"   # rule 3: redundant (same action/scope as rule 1)
        )
        findings = analyze(rules)
        by_rule = {f["rule"]: f["type"] for f in findings}
        assert by_rule[2] == "shadowed"
        assert by_rule[3] == "redundant"

    def test_permissive_any(self):
        rules = parse_rules_text("allow any from any to any\n")
        findings = analyze(rules)
        assert findings[0]["type"] == "permissive_any"
        assert findings[0]["severity"] == "high"

    def test_sensitive_port_from_anywhere(self):
        rules = parse_rules_text("allow tcp from any to any port 22\n")
        findings = analyze(rules)
        assert findings[0]["type"] == "permissive_sensitive_port"
        assert "22" in findings[0]["message"]

    def test_clean_ruleset_no_findings(self):
        rules = parse_rules_text(SAMPLE)
        assert analyze(rules) == []


class TestCli:
    def test_demo(self, capsys):
        assert main(["demo"]) == 0
        out = capsys.readouterr().out
        assert "demo OK" in out and "redundant" in out

    def test_analyze_and_eval(self, tmp_path, capsys):
        rules = tmp_path / "rules.txt"
        rules.write_text(SAMPLE + "allow tcp from any to any port 3389\n", encoding="utf-8")
        report = tmp_path / "r.json"
        assert main(["analyze", str(rules), "--json", str(report)]) == 0
        data = json.loads(report.read_text(encoding="utf-8"))
        assert data["rules"] == 4
        assert any(f["type"] == "permissive_sensitive_port" for f in data["findings"])
        capsys.readouterr()
        assert main(["analyze", str(rules), "--fail-on", "medium"]) == 1
        capsys.readouterr()
        assert main(["eval", str(rules), "--src", "10.0.0.9", "--dst", "203.0.113.5",
                     "--proto", "tcp", "--dport", "22"]) == 0
        assert "verdict=allow" in capsys.readouterr().out

    def test_analyze_bad_file(self, tmp_path, capsys):
        bad = tmp_path / "bad.txt"
        bad.write_text("frobnicate leverage\n", encoding="utf-8")
        assert main(["analyze", str(bad)]) == 2
