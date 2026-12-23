"""Tests for DNS and HTTP dissectors."""
from netscope import build_sample_records, parse_dns, parse_http, parse_packet


def dns_payload(i):
    return parse_packet(build_sample_records()[i], i).payload


def http_payload(i):
    return parse_packet(build_sample_records()[i], i).payload


class TestDns:
    def test_query(self):
        d = parse_dns(dns_payload(1))
        assert d is not None
        assert d["response"] is False
        assert d["id"] == 0x1234
        assert d["questions"] == [{"name": "example.com", "type": "A", "class": "IN"}]
        assert d["answers"] == []

    def test_response_with_compression_pointer(self):
        d = parse_dns(dns_payload(2))
        assert d["response"] is True
        assert len(d["answers"]) == 1
        ans = d["answers"][0]
        assert ans["name"] == "example.com"
        assert ans["type"] == "A"
        assert ans["ttl"] == 300
        assert ans["data"] == "93.184.216.34"

    def test_garbage_is_none(self):
        assert parse_dns(b"") is None
        assert parse_dns(b"\x00" * 11) is None
        assert parse_dns(b"not a dns packet at all....") is None

    def test_truncated_is_none(self):
        assert parse_dns(dns_payload(1)[:15]) is None


class TestHttp:
    def test_request(self):
        h = parse_http(http_payload(3))
        assert h["type"] == "request"
        assert h["method"] == "GET"
        assert h["target"] == "/index.html"
        assert h["version"] == "HTTP/1.1"
        assert h["headers"]["host"] == "example.com"
        assert h["headers"]["user-agent"] == "NetScope-Sample"

    def test_response(self):
        h = parse_http(http_payload(4))
        assert h["type"] == "response"
        assert h["status"] == 200
        assert h["reason"] == "OK"
        assert h["headers"]["content-type"] == "text/html"
        assert h["headers"]["content-length"] == "13"

    def test_non_http_is_none(self):
        assert parse_http(b"") is None
        assert parse_http(b"\x01\x02\x03binary") is None
        assert parse_http(b"random text here") is None
