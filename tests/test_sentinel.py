"""Tests for log parsing and attack-pattern detectors."""
import json
from datetime import datetime, timezone

import pytest

from sentinel import build_report, parse_auth_line, parse_json_line, parse_lines
from sentinel.cli import main
from sentinel.detectors import brute_force, credential_stuffing, rapid_ip_change, success_after_failures, sudo_abuse

BASE = datetime(2026, 12, 16, 10, 0, 0, tzinfo=timezone.utc).timestamp()


def auth_line(offset_s, msg):
    ts = datetime.fromtimestamp(BASE + offset_s, tz=timezone.utc)
    return ts.strftime("%b %d %H:%M:%S") + " web01 " + msg


def failed(user, ip, offset):
    return auth_line(offset, "sshd[1]: Failed password for %s from %s port 5000" % (user, ip))


def accepted(user, ip, offset):
    return auth_line(offset, "sshd[1]: Accepted password for %s from %s port 5000" % (user, ip))


class TestParsers:
    def test_failed_password(self):
        ev = parse_auth_line(failed("alice", "203.0.113.9", 0))
        assert ev.type == "ssh_failed" and ev.user == "alice" and ev.src_ip == "203.0.113.9"
        assert ev.ts == pytest.approx(BASE)

    def test_invalid_user(self):
        ev = parse_auth_line(auth_line(5, "sshd[1]: Invalid user admin from 198.51.100.2 port 22"))
        assert ev.type == "ssh_invalid_user" and ev.user == "admin"

    def test_accepted(self):
        ev = parse_auth_line(accepted("bob", "192.0.2.5", 60))
        assert ev.type == "login_success" and ev.user == "bob"

    def test_sudo_command(self):
        ev = parse_auth_line(auth_line(0, "sudo: alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/visudo"))
        assert ev.type == "sudo_command" and ev.user == "alice"
        assert ev.fields["command"] == "/usr/bin/visudo"

    def test_useradd(self):
        ev = parse_auth_line(auth_line(0, "useradd[9]: new user: name=mallory, UID=1005, GID=1005"))
        assert ev.type == "user_created" and ev.user == "mallory"

    def test_garbage_returns_none(self):
        assert parse_auth_line("not a log line") is None

    def test_json_line(self):
        line = json.dumps({"ts": BASE, "event": "login_failed", "user": "alice",
                           "src_ip": "203.0.113.9", "message": "bad password"})
        ev = parse_json_line(line)
        assert ev.type == "login_failed" and ev.user == "alice" and ev.src_ip == "203.0.113.9"

    def test_json_iso_timestamp(self):
        line = json.dumps({"timestamp": "2026-12-16T10:00:00Z", "type": "login_success",
                           "username": "bob", "client_ip": "192.0.2.5"})
        ev = parse_json_line(line)
        assert ev.type == "login_success" and ev.ts == pytest.approx(BASE)

    def test_parse_lines_malformed_count(self):
        events, bad = parse_lines([failed("a", "1.2.3.4", 0), "", "garbage line", accepted("a", "1.2.3.4", 5)])
        assert len(events) == 2 and bad == 1


class TestDetectors:
    def test_brute_force_window(self):
        lines = [failed("alice", "203.0.113.9", i * 30) for i in range(6)]
        events, _ = parse_lines(lines)
        findings = brute_force(events, threshold=5, window_s=600)
        assert len(findings) == 1 and findings[0]["count"] == 6

    def test_brute_force_below_threshold(self):
        lines = [failed("alice", "203.0.113.9", i * 30) for i in range(4)]
        events, _ = parse_lines(lines)
        assert brute_force(events, threshold=5) == []

    def test_brute_force_spread_out_not_flagged(self):
        lines = [failed("alice", "203.0.113.9", i * 3600) for i in range(6)]
        events, _ = parse_lines(lines)
        assert brute_force(events, threshold=5, window_s=600) == []

    def test_credential_stuffing(self):
        lines = [failed(u, "198.51.100.7", i * 20) for i, u in enumerate(["a", "b", "c", "d", "e"])]
        events, _ = parse_lines(lines)
        findings = credential_stuffing(events, threshold=5)
        assert len(findings) == 1
        assert findings[0]["distinct_users"] == ["a", "b", "c", "d", "e"]

    def test_success_after_failures(self):
        lines = [failed("alice", "203.0.113.9", i * 60) for i in range(3)]
        lines.append(accepted("alice", "203.0.113.9", 300))
        events, _ = parse_lines(lines)
        findings = success_after_failures(events, min_failures=3)
        assert len(findings) == 1 and findings[0]["prior_failures"] == 3

    def test_rapid_ip_change(self):
        lines = [accepted("bob", "192.0.2.5", 0), accepted("bob", "192.0.2.99", 60)]
        events, _ = parse_lines(lines)
        findings = rapid_ip_change(events, window_s=120)
        assert len(findings) == 1 and findings[0]["to_ip"] == "192.0.2.99"

    def test_sudo_abuse(self):
        lines = [auth_line(0, "sudo: alice : TTY=pts/0 ; PWD=/x ; USER=root ; COMMAND=/usr/bin/visudo"),
                 auth_line(10, "sudo: bob : TTY=pts/0 ; PWD=/x ; USER=root ; COMMAND=/bin/ls /tmp")]
        events, _ = parse_lines(lines)
        findings = sudo_abuse(events)
        assert len(findings) == 1 and findings[0]["user"] == "alice"


class TestCli:
    def test_demo(self, capsys):
        assert main(["demo"]) == 0
        out = capsys.readouterr().out
        assert "demo OK" in out and "brute_force" in out

    def test_analyze_file(self, tmp_path, capsys):
        log = tmp_path / "auth.log"
        lines = [failed("alice", "203.0.113.9", i * 30) for i in range(6)]
        log.write_text("\n".join(lines) + "\n", encoding="utf-8")
        out_json = tmp_path / "report.json"
        assert main(["analyze", str(log), "--json", str(out_json)]) == 0
        report = json.loads(out_json.read_text(encoding="utf-8"))
        assert report["summary"]["events"] == 6
        assert report["findings"][0]["type"] == "brute_force"
        assert "findings: 1" in capsys.readouterr().out
