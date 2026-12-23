"""Classic PCAP file reader/writer.

Supports the four magic variants (microsecond and nanosecond
resolutions, either byte order).  PCAPNG is intentionally out of
scope for now (see the README limitations).  Link types handled by
the parser layer: Ethernet (1), BSD loopback (0), raw IP (101) and
Linux cooked (113).
"""
from __future__ import annotations

import struct
from dataclasses import dataclass
from pathlib import Path
from typing import List, Union


@dataclass
class PacketRecord:
    ts: float
    captured: bytes
    original_len: int
    linktype: int


_MAGICS = {
    b"\xa1\xb2\xc3\xd4": (">", 1_000_000),   # big-endian, microseconds
    b"\xd4\xc3\xb2\xa1": ("<", 1_000_000),   # little-endian, microseconds
    b"\xa1\xb2\x3c\x4d": (">", 1_000_000_000),  # big-endian, nanoseconds
    b"\x4d\x3c\xb2\xa1": ("<", 1_000_000_000),  # little-endian, nanoseconds
}


def read_pcap(path: Union[str, Path]) -> List[PacketRecord]:
    """Read a classic PCAP file into packet records.

    Raises ValueError on a bad magic, truncated global header, or a
    packet whose captured bytes run past the end of the file.
    """
    data = Path(path).read_bytes()
    if len(data) < 24:
        raise ValueError("file too short for a PCAP global header")
    magic = data[:4]
    if magic not in _MAGICS:
        raise ValueError("not a classic PCAP file (bad magic %r)" % (magic,))
    endian, resolution = _MAGICS[magic]
    _vmaj, _vmin, _tz, _sig, _snap, linktype = struct.unpack_from(
        endian + "HHiIII", data, 4)

    records: List[PacketRecord] = []
    offset = 24
    while offset < len(data):
        if offset + 16 > len(data):
            raise ValueError("truncated packet header at offset %d" % offset)
        ts_sec, ts_frac, incl_len, orig_len = struct.unpack_from(
            endian + "IIII", data, offset)
        offset += 16
        if offset + incl_len > len(data):
            raise ValueError("truncated packet data at offset %d" % (offset - 16))
        records.append(PacketRecord(
            ts=ts_sec + ts_frac / resolution,
            captured=data[offset:offset + incl_len],
            original_len=orig_len,
            linktype=linktype,
        ))
        offset += incl_len
    return records


def write_pcap(path: Union[str, Path], records: List[PacketRecord]) -> None:
    """Write records as a little-endian microsecond PCAP (Ethernet)."""
    out = bytearray()
    out += b"\xd4\xc3\xb2\xa1"
    out += struct.pack("<HHiIII", 2, 4, 0, 0, 65535, 1)
    for rec in records:
        sec = int(rec.ts)
        usec = int(round((rec.ts - sec) * 1_000_000))
        if usec >= 1_000_000:
            sec, usec = sec + 1, usec - 1_000_000
        out += struct.pack("<IIII", sec, usec, len(rec.captured), rec.original_len)
        out += rec.captured
    Path(path).write_bytes(bytes(out))
