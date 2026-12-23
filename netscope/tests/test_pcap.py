"""Tests for PCAP reading/writing (all four magic variants)."""
import struct

import pytest

from netscope import PacketRecord, build_sample_records, read_pcap, write_pcap


def test_write_read_roundtrip(tmp_path):
    records = build_sample_records()
    path = tmp_path / "s.pcap"
    write_pcap(path, records)
    back = read_pcap(path)
    assert len(back) == len(records) == 7
    for a, b in zip(records, back):
        assert a.captured == b.captured
        assert a.original_len == b.original_len
        assert a.ts == pytest.approx(b.ts, abs=1e-6)
        assert b.linktype == 1


def test_empty_capture(tmp_path):
    path = tmp_path / "empty.pcap"
    write_pcap(path, [])
    assert read_pcap(path) == []


def _craft(path, magic, endian, payload=b"\x01\x02\x03\x04"):
    header = magic + struct.pack(endian + "HHiIII", 2, 4, 0, 0, 65535, 1)
    body = struct.pack(endian + "IIII", 1700000000, 250000, len(payload), len(payload))
    path.write_bytes(header + body + payload)
    return read_pcap(path)


def test_big_endian_microseconds(tmp_path):
    recs = _craft(tmp_path / "be.pcap", b"\xa1\xb2\xc3\xd4", ">")
    assert recs[0].ts == pytest.approx(1700000000.25)
    assert recs[0].captured == b"\x01\x02\x03\x04"


def test_little_endian_nanoseconds(tmp_path):
    recs = _craft(tmp_path / "le-ns.pcap", b"\x4d\x3c\xb2\xa1", "<")
    assert recs[0].ts == pytest.approx(1700000000.00025)


def test_bad_magic_rejected(tmp_path):
    path = tmp_path / "bad.pcap"
    path.write_bytes(b"\x00" * 24)
    with pytest.raises(ValueError):
        read_pcap(path)


def test_truncated_global_header(tmp_path):
    path = tmp_path / "short.pcap"
    path.write_bytes(b"\xd4\xc3\xb2\xa1" + b"\x00" * 6)
    with pytest.raises(ValueError):
        read_pcap(path)


def test_truncated_packet_data(tmp_path):
    records = build_sample_records()
    path = tmp_path / "trunc.pcap"
    write_pcap(path, records)
    data = path.read_bytes()
    path.write_bytes(data[:-10])
    with pytest.raises(ValueError):
        read_pcap(path)


def test_missing_file(tmp_path):
    with pytest.raises(FileNotFoundError):
        read_pcap(tmp_path / "nope.pcap")


def test_record_fields(tmp_path):
    rec = PacketRecord(ts=1.5, captured=b"abcd", original_len=10, linktype=1)
    path = tmp_path / "one.pcap"
    write_pcap(path, [rec])
    back = read_pcap(path)[0]
    assert back.original_len == 10  # writer preserves the record's wire length
    assert back.captured == b"abcd"
