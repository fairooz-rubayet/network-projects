"""Application-layer dissectors: DNS (RFC 1035 subset) and HTTP/1.x.

Both return plain dicts (JSON-ready) or ``None`` when the payload
does not look like the protocol / is truncated.
"""
from __future__ import annotations

import ipaddress
import struct
from typing import Dict, List, Optional, Tuple

DNS_TYPES = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX",
             16: "TXT", 28: "AAAA", 33: "SRV", 255: "ANY"}
DNS_CLASSES = {1: "IN", 3: "CH", 4: "HS", 255: "ANY"}


def _read_name(data: bytes, offset: int) -> Tuple[str, int]:
    labels: List[str] = []
    jumped = False
    next_offset = offset
    jumps = 0
    while True:
        if offset >= len(data):
            raise ValueError("DNS name runs past end of packet")
        length = data[offset]
        if length == 0:
            offset += 1
            break
        if length & 0xC0 == 0xC0:
            if offset + 1 >= len(data):
                raise ValueError("truncated DNS compression pointer")
            pointer = ((length & 0x3F) << 8) | data[offset + 1]
            if not jumped:
                next_offset = offset + 2
            jumped = True
            offset = pointer
            jumps += 1
            if jumps > 10:
                raise ValueError("too many DNS compression jumps")
            continue
        if length & 0xC0:
            raise ValueError("invalid DNS label byte 0x%02x" % length)
        offset += 1
        if offset + length > len(data):
            raise ValueError("truncated DNS label")
        labels.append(data[offset:offset + length].decode("utf-8", "replace"))
        offset += length
    return ".".join(labels), (next_offset if jumped else offset)


def _format_rdata(data: bytes, rtype: int, offset: int, rdlen: int) -> str:
    raw = data[offset:offset + rdlen]
    try:
        if rtype == 1 and rdlen == 4:
            return str(ipaddress.IPv4Address(raw))
        if rtype == 28 and rdlen == 16:
            return str(ipaddress.IPv6Address(raw))
        if rtype in (2, 5, 12):
            name, _ = _read_name(data, offset)
            return name
        if rtype == 15 and rdlen >= 3:
            pref = struct.unpack_from(">H", raw, 0)[0]
            name, _ = _read_name(data, offset + 2)
            return "%d %s" % (pref, name)
        if rtype == 16:
            return raw.decode("utf-8", "replace")
    except (ValueError, struct.error):
        pass
    return raw.hex()


def parse_dns(payload: bytes) -> Optional[Dict]:
    """Parse a DNS message; ``None`` if it is not a well-formed one."""
    if len(payload) < 12:
        return None
    try:
        msg_id, flags, qd, an, ns, ar = struct.unpack_from(">HHHHHH", payload, 0)
        offset = 12
        questions = []
        for _ in range(qd):
            name, offset = _read_name(payload, offset)
            qtype, qclass = struct.unpack_from(">HH", payload, offset)
            offset += 4
            questions.append({"name": name, "type": DNS_TYPES.get(qtype, str(qtype)),
                              "class": DNS_CLASSES.get(qclass, str(qclass))})
        answers = []
        for _ in range(an + ns + ar):
            name, offset = _read_name(payload, offset)
            rtype, rclass, ttl, rdlen = struct.unpack_from(">HHIH", payload, offset)
            offset += 10
            if offset + rdlen > len(payload):
                raise ValueError("truncated DNS rdata")
            answers.append({"name": name, "type": DNS_TYPES.get(rtype, str(rtype)),
                            "class": DNS_CLASSES.get(rclass, str(rclass)), "ttl": ttl,
                            "data": _format_rdata(payload, rtype, offset, rdlen)})
            offset += rdlen
    except (ValueError, struct.error):
        return None
    return {
        "id": msg_id,
        "response": bool(flags & 0x8000),
        "opcode": (flags >> 11) & 0xF,
        "questions": questions,
        "answers": answers,
    }


_HTTP_METHODS = {"GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS", "PATCH",
                 "TRACE", "CONNECT"}


def parse_http(payload: bytes) -> Optional[Dict]:
    """Parse an HTTP/1.x request or response head; ``None`` otherwise."""
    if not payload:
        return None
    text = payload.decode("iso-8859-1", "replace")
    lines = text.splitlines()
    if not lines:
        return None
    first = lines[0].strip()
    headers: Dict[str, str] = {}
    for line in lines[1:]:
        if not line.strip():
            break
        if ":" in line:
            key, value = line.split(":", 1)
            headers[key.strip().lower()] = value.strip()
    keep = {k: headers[k] for k in ("host", "user-agent", "content-type",
                                    "content-length", "server")
            if k in headers}
    parts = first.split()
    if len(parts) >= 3 and parts[0] in _HTTP_METHODS and parts[2].startswith("HTTP/"):
        return {"type": "request", "method": parts[0], "target": parts[1],
                "version": parts[2], "headers": keep}
    if len(parts) >= 2 and parts[0].startswith("HTTP/"):
        try:
            status = int(parts[1])
        except ValueError:
            return None
        return {"type": "response", "version": parts[0], "status": status,
                "reason": " ".join(parts[2:]), "headers": keep}
    return None
