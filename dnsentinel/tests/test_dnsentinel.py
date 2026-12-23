"""Tests for dnsentinel DNS zone-file security auditor."""

import pytest

from dnsentinel.core import (
    audit_zone,
    detect_typosquat,
    DMARCRecord,
    SPFRecord,
    TTLInfo,
    WildcardWarning,
    audit_zone,
    parse_dmarc,
    parse_spf,
    check_wildcards,
    analyze_ttl,
)


class TestSPF:
    def test_parse_spf_basic(self):
        r = parse_spf("v=spf1 ip4:10.0.0.0/24 -all")
        assert r is not None
        assert r.raw == "v=spf1 ip4:10.0.0.0/24 -all"
        assert any(m.startswith("ip4:") for m in r.mechanisms)

    def test_spf_neutral(self):
        r = parse_spf("v=spf1 ?all")
        assert r is not None
        assert r.is_neutral_or_none() is True

    def test_spf_has_all(self):
        r = parse_spf("v=spf1 ip4:10.0.0.0/24")
        assert r is not None
        assert r.has_all_mechanism() is True


class TestDMARC:
    def test_parse_dmarc_basic(self):
        r = parse_dmarc("v=DMARC1 p=quarantine pct=100 rua=mailto:admin@example.com")
        assert r is not None
        assert r.policy == "p=quarantine"
        assert "p=quarantine" in r.policy
        assert r.pct == 100

    def test_dmarc_enforcement(self):
        r = parse_dmarc("v=DMARC1 p=reject")
        assert r.enforcement_policy() == "reject"


class TestWildcards:
    def test_check_wildcards(self):
        labels = ["*.example.com", "test.example.com", "*"]
        found = check_wildcards(labels)
        assert len(found) == 2  # "*.example.com" and "*"

    def test_no_wildcards(self):
        labels = ["ns1.example.com", "mail.example.com"]
        found = check_wildcards(labels)
        assert found == []

    def test_wildcard_placeholder(self):
        wc = WildcardWarning(label="*.example.com", found=True, placeholder=False)
        assert wc.placeholder is False
        wc2 = WildcardWarning(label="*", found=True, placeholder=True)
        assert wc2.placeholder is True


class TestTTL:
    def test_analyze_ttl_low(self):
        ttl = analyze_ttl([30, 60, 120])
        assert ttl.typical == 70
        assert ttl.flagged is True

    def test_analyze_ttl_high(self):
        ttl = analyze_ttl([3600, 86400])
        assert ttl.typical == 45000
        assert ttl.flagged is False

    def test_analyze_ttl_empty(self):
        ttl = analyze_ttl([])
        assert ttl.typical == 0
        assert ttl.flagged is False


class TestTyposquat:
    def test_typosquat_simple(self):
        # "paypa1.com" vs "paypal.com" - single char substitution (1<->l)
        assert detect_typosquat("paypa1.com", {"paypal.com"}) is True

    def test_no_typosquat(self):
        assert detect_typosquat("legit.com", {"legit.com"}) is False

    def test_typosquat_known(self):
        assert detect_typosquat("example.com", {"example.com"}) is False


class TestAuditRoundtrip:
    def test_spf_only(self):
        result = audit_zone(
            "example.com",
            txt_records=["v=spf1 ip4:10.0.0.0/24 -all"],
        )
        assert result.spf is not None
        assert result.spf.raw == "v=spf1 ip4:10.0.0.0/24 -all"
        assert result.spf.is_neutral_or_none() is False

    def test_dmarc_enforcement_upgrade(self):
        result = audit_zone(
            "example.com",
            txt_records=["v=DMARC1 p=reject"],
        )
        assert result.dmarc is not None
        assert result.dmarc.enforcement_policy() == "reject"

    def test_wildcard_detection(self):
        result = audit_zone(
            "example.com",
            txt_records=[],
            labels=["*.example.com", "malicious.example.com"],
        )
        assert len(result.wildcards) == 1
        assert result.wildcards[0].label == "*.example.com"

    def test_low_ttl_flagged(self):
        result = audit_zone(
            "example.com",
            txt_records=[],
            ttl_values=[30, 60],
        )
        assert result.ttl is not None
        assert result.ttl.flagged is True

    def test_high_ttl_not_flagged(self):
        result = audit_zone(
            "example.com",
            txt_records=[],
            ttl_values=[3600, 86400],
        )
        assert result.ttl is not None
        assert result.ttl.flagged is False

    def test_typosquat_risk(self):
        result = audit_zone(
            "paypa1.com",
            txt_records=["v=spf1 -all"],
            known_safe_domains={"paypal.com"},
        )
        assert result.typosquat is True
        assert any("typosquatting" in n.lower() for n in result.notes)

    def test_clean_zone_no_findings(self):
        result = audit_zone(
            "example.com",
            txt_records=["v=spf1 ip4:10.0.0.0/24 -all"],
            labels=[],
            ttl_values=[3600, 86400],
            known_safe_domains={"example.com"},
        )
        # Should have at least SPF parsed, but no warnings
        assert result.spf is not None
        assert result.typosquat is False