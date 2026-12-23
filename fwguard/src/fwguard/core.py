"""Firewall rule model, DSL parser, first-match evaluator, analyser.

Rule DSL (one rule per line, ``#`` comments allowed)::

    allow tcp from 10.0.0.0/24 to any port 443
    deny  udp from any to any port 53 out
    allow icmp from any to any
    reject tcp from any to 192.0.2.0/24 port 22,80 in

Actions: ``allow|accept``, ``deny|drop``, ``reject``.
Protocols: ``tcp|udp|icmp|any``.  Addresses: ``any``, a single IP, or a
CIDR range (hostnames are rejected rather than guessed).
Ports (destination): ``443``, ``22,80,443``, ``8000-9000``, or omitted/``any``.
Direction: trailing ``in``/``out`` (packet direction) or a named interface
after ``in``/``out`` such as ``in eth0``.
"""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence, Tuple

ACTIONS = {"allow": "allow", "accept": "allow", "deny": "deny",
           "drop": "deny", "reject": "reject"}
PROTOCOLS = {"tcp", "udp", "icmp", "any"}
SENSITIVE_PORTS = {22, 3389, 3306, 5432, 6379, 9200, 27017, 2375, 2379}


class RuleParseError(ValueError):
    pass


@dataclass
class Rule:
    action: str
    protocol: str = "any"
    src_text: str = "any"
    dst_text: str = "any"
    src_network: Optional[object] = None   # ipaddress network | None = any
    dst_network: Optional[object] = None
    port_ranges: Optional[List[Tuple[int, int]]] = None  # None = any port
    direction: Optional[str] = None        # "in" | "out" | None
    iface: Optional[str] = None            # named interface or None
    line_no: int = 0
    raw: str = ""

    def ports_text(self) -> str:
        if not self.port_ranges:
            return "any"
        return ",".join(str(a) if a == b else "%d-%d" % (a, b)
                        for a, b in self.port_ranges)

    def __str__(self) -> str:
        return "%s %s from %s to %s port %s" % (
            self.action, self.protocol, self.src_text, self.dst_text, self.ports_text())


@dataclass
class Packet:
    src_ip: str
    dst_ip: str
    protocol: str = "tcp"
    sport: Optional[int] = None
    dport: Optional[int] = None
    direction: str = "in"
    iface: Optional[str] = None


def _parse_network(text: str, lineno: int):
    if text.lower() == "any":
        return None
    try:
        return ipaddress.ip_network(text, strict=False)
    except ValueError:
        raise RuleParseError("line %d: invalid address/network %r" % (lineno, text))


def _parse_ports(spec: str, lineno: int) -> Optional[List[Tuple[int, int]]]:
    if spec.lower() == "any":
        return None
    ranges = []
    for part in spec.split(","):
        part = part.strip()
        if "-" in part:
            lo_s, hi_s = part.split("-", 1)
            try:
                lo, hi = int(lo_s), int(hi_s)
            except ValueError:
                raise RuleParseError("line %d: invalid port range %r" % (lineno, spec))
        else:
            try:
                lo = hi = int(part)
            except ValueError:
                raise RuleParseError("line %d: invalid port %r" % (lineno, part))
        if not (0 <= lo <= hi <= 65535):
            raise RuleParseError("line %d: port range out of bounds %r" % (lineno, spec))
        ranges.append((lo, hi))
    return ranges


def parse_rule_line(line: str, lineno: int = 1) -> Optional[Rule]:
    raw = line
    line = line.split("#", 1)[0].strip()
    if not line:
        return None
    tokens = line.split()
    pos = 0

    def take(what):
        nonlocal pos
        if pos >= len(tokens):
            raise RuleParseError("line %d: expected %s" % (lineno, what))
        tok = tokens[pos]
        pos += 1
        return tok

    def expect(word):
        tok = take("'%s'" % word)
        if tok.lower() != word:
            raise RuleParseError("line %d: expected '%s', got %r" % (lineno, word, tok))

    action_raw = take("action").lower()
    if action_raw not in ACTIONS:
        raise RuleParseError("line %d: unknown action %r" % (lineno, action_raw))
    proto = take("protocol").lower()
    if proto == "all":
        proto = "any"
    if proto not in PROTOCOLS:
        raise RuleParseError("line %d: unknown protocol %r" % (lineno, proto))
    expect("from")
    src_text = take("source address")
    expect("to")
    dst_text = take("destination address")

    port_ranges = None
    direction = None
    iface = None
    while pos < len(tokens):
        tok = tokens[pos].lower()
        pos += 1
        if tok == "port":
            if pos >= len(tokens):
                raise RuleParseError("line %d: 'port' needs a value" % lineno)
            port_ranges = _parse_ports(tokens[pos], lineno)
            pos += 1
        elif tok in ("in", "out"):
            direction = tok
            if pos < len(tokens) and tokens[pos].lower() not in ("port", "in", "out"):
                iface = tokens[pos]
                pos += 1
        else:
            raise RuleParseError("line %d: unexpected token %r" % (lineno, tokens[pos - 1]))

    return Rule(action=ACTIONS[action_raw], protocol=proto,
                src_text=src_text, dst_text=dst_text,
                src_network=_parse_network(src_text, lineno),
                dst_network=_parse_network(dst_text, lineno),
                port_ranges=port_ranges, direction=direction, iface=iface,
                line_no=lineno, raw=raw.strip())


def parse_rules_text(text: str) -> List[Rule]:
    rules = []
    for lineno, line in enumerate(text.splitlines(), 1):
        rule = parse_rule_line(line, lineno)
        if rule is not None:
            rules.append(rule)
    return rules


def rule_from_dict(data: Dict, lineno: int = 0) -> Rule:
    action = ACTIONS.get(str(data.get("action", "")).lower())
    if action is None:
        raise RuleParseError("rule %d: unknown action %r" % (lineno, data.get("action")))
    proto = str(data.get("protocol", "any")).lower()
    if proto == "all":
        proto = "any"
    if proto not in PROTOCOLS:
        raise RuleParseError("rule %d: unknown protocol %r" % (lineno, proto))
    src_text = str(data.get("src", "any"))
    dst_text = str(data.get("dst", "any"))
    ports = data.get("ports")
    port_ranges = None
    if ports not in (None, "any"):
        port_ranges = _parse_ports(str(ports), lineno)
    return Rule(action=action, protocol=proto, src_text=src_text, dst_text=dst_text,
                src_network=_parse_network(src_text, lineno),
                dst_network=_parse_network(dst_text, lineno),
                port_ranges=port_ranges,
                direction=data.get("direction"), iface=data.get("iface"),
                line_no=lineno)


def _in_network(ip_text: str, network) -> bool:
    if network is None:
        return True
    try:
        ip = ipaddress.ip_address(ip_text)
    except ValueError:
        return False
    return ip.version == network.version and ip in network


def _port_matches(ranges, port) -> bool:
    if ranges is None:
        return True
    if port is None:
        return False
    return any(lo <= port <= hi for lo, hi in ranges)


def rule_matches(rule: Rule, packet: Packet) -> bool:
    if rule.protocol != "any" and rule.protocol != packet.protocol.lower():
        return False
    if not _in_network(packet.src_ip, rule.src_network):
        return False
    if not _in_network(packet.dst_ip, rule.dst_network):
        return False
    if rule.port_ranges is not None:
        if packet.protocol.lower() not in ("tcp", "udp"):
            return False
        if not _port_matches(rule.port_ranges, packet.dport):
            return False
    if rule.direction is not None and rule.direction != packet.direction:
        return False
    if rule.iface is not None and rule.iface != packet.iface:
        return False
    return True


def evaluate(rules: Sequence[Rule], packet: Packet, default: str = "deny"):
    """First-match evaluation. Returns (verdict, rule_index_or_None)."""
    for i, rule in enumerate(rules):
        if rule_matches(rule, packet):
            return rule.action, i
    return default, None


def _network_covers(outer, inner) -> bool:
    if outer is None:
        return True
    if inner is None:
        return False
    return inner.version == outer.version and inner.subnet_of(outer)


def _ports_cover(outer_ranges, inner_ranges) -> bool:
    if outer_ranges is None:
        return True
    if inner_ranges is None:
        return False
    return all(any(olo <= ilo and ihi <= ohi for olo, ohi in outer_ranges)
               for ilo, ihi in inner_ranges)


def covers(outer: Rule, inner: Rule) -> bool:
    """True when every packet inner could match is also matched by outer."""
    if outer.protocol != "any" and outer.protocol != inner.protocol:
        return False
    if not _network_covers(outer.src_network, inner.src_network):
        return False
    if not _network_covers(outer.dst_network, inner.dst_network):
        return False
    if not _ports_cover(outer.port_ranges, inner.port_ranges):
        return False
    if outer.direction is not None and outer.direction != inner.direction:
        return False
    if outer.iface is not None and outer.iface != inner.iface:
        return False
    return True


def analyze(rules: Sequence[Rule]) -> List[Dict]:
    findings: List[Dict] = []
    for i, rule in enumerate(rules):
        for j in range(i):
            if covers(rules[j], rule):
                kind = "redundant" if rules[j].action == rule.action else "shadowed"
                findings.append({
                    "type": kind, "severity": "low" if kind == "redundant" else "medium",
                    "rule": i + 1, "shadowed_by": j + 1,
                    "message": "rule %d (%s) is unreachable: earlier rule %d covers it"
                               % (i + 1, rule, j + 1),
                })
                break
        if rule.action == "allow":
            if rule.src_network is None and rule.dst_network is None \
                    and rule.protocol == "any" and rule.port_ranges is None:
                findings.append({
                    "type": "permissive_any", "severity": "high", "rule": i + 1,
                    "message": "rule %d allows any protocol from any source to any destination/port" % (i + 1),
                })
            elif rule.src_network is None:
                exposed = set()
                if rule.port_ranges is None:
                    exposed = set(SENSITIVE_PORTS)
                else:
                    for lo, hi in rule.port_ranges:
                        exposed |= {p for p in SENSITIVE_PORTS if lo <= p <= hi}
                if exposed:
                    findings.append({
                        "type": "permissive_sensitive_port", "severity": "medium",
                        "rule": i + 1,
                        "message": "rule %d allows any source to sensitive port(s) %s"
                                   % (i + 1, ", ".join(str(p) for p in sorted(exposed))),
                    })
    return findings
